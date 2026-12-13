"""架空のメール配信サービスの管理画面（教材）。

利用者向けの管理画面（ログイン・閲覧・CSV出力）と、運用担当者向けの保守用の窓口を持つ。
"""
import base64
import binascii
import csv
import hashlib
import hmac
import io
import logging
import os
import pathlib
import re
import secrets
from typing import Literal, NoReturn, Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Path, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_COOKIE = "lab_admin_session"
SESSION_HOURS = 8
PERMIT_SECONDS = 60  # 出力許可の有効期間（db/init.sql の CHECK でも上限を固定している）
REAUTH_LIMIT = 3  # 出力前の再認証を続けて間違えられる回数
SESSION_LOG_KEY = os.environ["SESSION_LOG_KEY"].encode("utf-8")  # 記録用の識別子を作る鍵（DB には置かない）
ADMIN_HTML = (pathlib.Path(__file__).parent / "admin.html").read_text(encoding="utf-8")

logger = logging.getLogger("delivery_console")
app = FastAPI(title="Delivery Console Demo", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ExportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    list_id: str = Field(pattern=r"^[A-Za-z0-9-]{1,32}$")
    purpose: Literal["delivery_check", "unsubscribe_sync"]


class ExportPermitIn(ExportIn):
    password: str = Field(min_length=1, max_length=128)


@app.exception_handler(psycopg.Error)
async def handle_db_error(_request: Request, exc: psycopg.Error):
    logger.error("database error: sqlstate=%s", getattr(exc, "sqlstate", "unknown"))
    return JSONResponse(status_code=500, content={"detail": "internal_server_error"})


@app.middleware("http")
async def no_store(request: Request, call_next):
    response = await call_next(request)
    response.headers["Cache-Control"] = "no-store"
    return response


def get_conn():
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


def sha256_hex(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def verify_password(password: str, stored: Optional[str]) -> bool:
    # 利用者がいないときも同じだけ計算し、応答時間の差を小さくする
    _, salt, digest = (stored or f"scrypt:{'00' * 16}:{'00' * 32}").split(":")
    got = hashlib.scrypt(password.encode("utf-8"), salt=bytes.fromhex(salt), n=2**14, r=8, p=1, dklen=32)
    return hmac.compare_digest(got.hex(), digest) and stored is not None


def client_addr(request: Request) -> str:
    """接続元。gateway が必ず上書きするヘッダーだけを使う。"""
    return request.headers.get("x-lab-client-addr", "")


def user_agent(request: Request) -> str:
    return request.headers.get("user-agent", "")[:200]


def session_ref(token: str) -> str:
    """記録用のセッション識別子。同じセッションを追えるが、元の値にも DB の照合値にも戻せない。"""
    return hmac.new(SESSION_LOG_KEY, token.encode("utf-8"), hashlib.sha256).hexdigest()[:32]


def record(
    conn: psycopg.Connection,
    request: Request,
    action: str,
    target_ref: str,
    decision: str,
    *,
    actor: Optional[str] = None,
    reason: Optional[str] = None,
    ref: Optional[str] = None,
    row_count: Optional[int] = None,
    alert_kind: Optional[str] = None,
) -> None:
    """操作を記録する。セッションの値・パスワード・出力許可・配信先の中身は渡さない。"""
    conn.execute(
        """
        INSERT INTO operation_logs
            (actor, action, target_ref, decision, reason, session_ref, client_addr, row_count, alert_kind)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (actor, action, target_ref, decision, reason, ref, client_addr(request), row_count, alert_kind),
    )


def deny(conn: psycopg.Connection, request: Request, status: int, detail: str, action: str, target_ref: str, **log) -> NoReturn:
    """拒否を記録して確定させてから、エラーを返す。"""
    record(conn, request, action, target_ref, "denied", **log)
    conn.commit()
    raise HTTPException(status_code=status, detail=detail)


def require_session(conn: psycopg.Connection, request: Request, action: str, target_ref: str) -> dict:
    """セッションを確かめる。発行時と接続元・端末名が違えば、失効させて再ログインを求める。"""
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or len(token) > 128:
        deny(conn, request, 401, "login_required", action, target_ref, reason="no_session")
    row = conn.execute(
        """
        SELECT s.session_id, s.issued_client_addr, s.issued_user_agent,
               s.revoked_at IS NOT NULL AS is_revoked, s.expires_at <= now() AS is_expired,
               u.user_id, u.login_id, u.role_name, u.env_code
        FROM admin_sessions s
        JOIN admin_users u ON u.user_id = s.user_id
        WHERE s.token_sha256 = %s
        """,
        (sha256_hex(token),),
    ).fetchone()
    if not row:
        deny(conn, request, 401, "login_required", action, target_ref, reason="unknown_session")

    row["ref"] = session_ref(token)
    # 接続元が取れないときも不一致として扱う
    same_env = (
        client_addr(request) != ""
        and client_addr(request) == row["issued_client_addr"]
        and user_agent(request) == row["issued_user_agent"]
    )
    log = {"actor": row["login_id"], "ref": row["ref"], "alert_kind": None if same_env else "session_env_changed"}
    if row["is_revoked"] or row["is_expired"]:
        reason = "session_revoked" if row["is_revoked"] else "session_expired"
        deny(conn, request, 401, "login_required", action, target_ref, reason=reason, **log)
    if not same_env:
        revoke_session(conn, row["session_id"], "env_changed")
        deny(conn, request, 401, "login_required", action, target_ref, reason="session_env_changed", **log)
    return row


def revoke_session(conn: psycopg.Connection, session_id: int, reason: str) -> None:
    conn.execute(
        "UPDATE admin_sessions SET revoked_at = now(), revoke_reason = %s WHERE session_id = %s AND revoked_at IS NULL",
        (reason, session_id),
    )


def find_exportable_list(conn: psycopg.Connection, session: dict, list_id: str) -> bool:
    """出力の役割を持ち、かつ自分の環境の配信リストであることを確かめる。"""
    if session["role_name"] != "operator":
        return False
    return (
        conn.execute(
            "SELECT 1 FROM delivery_lists WHERE list_id = %s AND env_code = %s",
            (list_id, session["env_code"]),
        ).fetchone()
        is not None
    )


@app.get("/ready")
def ready():
    with get_conn() as conn:
        cnt = conn.execute("SELECT count(*) AS cnt FROM recipients").fetchone()["cnt"]
    return {"status": "ok", "service": "jusnity-session-export-lab", "variant": "hardened-solution", "recipients_seeded": cnt}


@app.get("/", response_class=HTMLResponse)
def admin_page():
    return HTMLResponse(ADMIN_HTML)


@app.post("/api/login")
def login(body: LoginIn, request: Request, response: Response):
    with get_conn() as conn:
        user = conn.execute(
            "SELECT user_id, login_id, password_hash FROM admin_users WHERE login_id = %s", (body.login_id,)
        ).fetchone()
        if not verify_password(body.password, user["password_hash"] if user else None):
            # 入力されたIDは記録しない（パスワードの打ち間違いが混ざることがあるため）
            deny(conn, request, 401, "login_failed", "login", "console", reason="bad_credentials", actor=user["login_id"] if user else None)
        token = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO admin_sessions (token_sha256, user_id, issued_client_addr, issued_user_agent, expires_at)
            VALUES (%s, %s, %s, %s, now() + make_interval(hours => %s))
            """,
            (sha256_hex(token), user["user_id"], client_addr(request), user_agent(request), SESSION_HOURS),
        )
        record(conn, request, "login", "console", "allowed", actor=user["login_id"], ref=session_ref(token))
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", max_age=SESSION_HOURS * 3600, path="/")
    return {"login_id": user["login_id"]}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    with get_conn() as conn:
        session = require_session(conn, request, "logout", "console")
        revoke_session(conn, session["session_id"], "logout")
        record(conn, request, "logout", "console", "allowed", actor=session["login_id"], ref=session["ref"])
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "logged_out"}


@app.get("/api/admin/overview")
def overview(request: Request):
    with get_conn() as conn:
        session = require_session(conn, request, "view", "overview")
        lists = conn.execute(
            """
            SELECT l.list_id, l.title, count(r.recipient_id) AS recipient_count
            FROM delivery_lists l LEFT JOIN recipients r ON r.list_id = l.list_id
            WHERE l.env_code = %s GROUP BY l.list_id, l.title ORDER BY l.list_id
            """,
            (session["env_code"],),
        ).fetchall()
        record(conn, request, "view", "overview", "allowed", actor=session["login_id"], ref=session["ref"], row_count=len(lists))
    return {
        "login_id": session["login_id"],
        "role_name": session["role_name"],
        "env_code": session["env_code"],
        "client_addr": client_addr(request),
        "lists": lists,
    }


@app.post("/api/export-permits", status_code=201)
def issue_export_permit(body: ExportPermitIn, request: Request):
    """本人のパスワードを確かめ直し、この出力にだけ使える短命・1回限りの許可を発行する。"""
    target = f"{body.list_id}:{body.purpose}"
    with get_conn() as conn:
        session = require_session(conn, request, "export_permit", target)
        log = {"actor": session["login_id"], "ref": session["ref"]}
        if not find_exportable_list(conn, session, body.list_id):
            deny(conn, request, 403, "export_not_allowed", "export_permit", target, reason="role_or_env", **log)
        # 同じセッションの再認証を1件ずつ処理し、並行した試行で回数の上限を越えさせない
        locked = conn.execute(
            """
            SELECT s.reauth_failures, u.password_hash
            FROM admin_sessions s JOIN admin_users u ON u.user_id = s.user_id
            WHERE s.session_id = %s AND s.revoked_at IS NULL FOR UPDATE OF s
            """,
            (session["session_id"],),
        ).fetchone()
        if not locked:
            deny(conn, request, 401, "login_required", "export_permit", target, reason="session_revoked", **log)
        if not verify_password(body.password, locked["password_hash"]):
            failures = locked["reauth_failures"] + 1
            conn.execute("UPDATE admin_sessions SET reauth_failures = %s WHERE session_id = %s", (failures, session["session_id"]))
            if failures >= REAUTH_LIMIT:
                revoke_session(conn, session["session_id"], "reauth_limit")
                deny(conn, request, 401, "login_required", "export_permit", target, reason="reauth_limit", alert_kind="reauth_limit", **log)
            deny(conn, request, 403, "reauthentication_failed", "export_permit", target, reason="bad_credentials", **log)
        conn.execute("UPDATE admin_sessions SET reauth_failures = 0 WHERE session_id = %s", (session["session_id"],))
        permit = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO export_permits (permit_sha256, session_id, list_id, purpose, expires_at)
            VALUES (%s, %s, %s, %s, now() + make_interval(secs => %s))
            """,
            (sha256_hex(permit), session["session_id"], body.list_id, body.purpose, PERMIT_SECONDS),
        )
        record(conn, request, "export_permit", target, "allowed", **log)
    return {"permit": permit, "expires_in": PERMIT_SECONDS}


@app.post("/api/exports/recipients")
def export_recipients(body: ExportIn, request: Request, x_export_permit: Optional[str] = Header(default=None, max_length=128)):
    target = f"{body.list_id}:{body.purpose}"
    with get_conn() as conn:
        session = require_session(conn, request, "export", target)
        log = {"actor": session["login_id"], "ref": session["ref"]}
        if not find_exportable_list(conn, session, body.list_id):
            deny(conn, request, 403, "export_not_allowed", "export", target, reason="role_or_env", **log)
        # 1文の UPDATE で使用済みにするので、同時に送られても通るのは1件だけ。
        # 使用済みの印・CSVの取得・記録は同じトランザクションで確定する。
        used = conn.execute(
            """
            UPDATE export_permits SET used_at = now()
            WHERE permit_sha256 = %s AND session_id = %s AND list_id = %s AND purpose = %s
              AND used_at IS NULL AND expires_at > now()
            RETURNING permit_id
            """,
            (sha256_hex(x_export_permit or ""), session["session_id"], body.list_id, body.purpose),
        ).fetchone()
        if not used:
            deny(conn, request, 403, "export_permit_required", "export", target, reason="permit_invalid", **log)
        rows = conn.execute(
            """
            SELECT recipient_id, email, display_name, delivery_status
            FROM recipients WHERE list_id = %s ORDER BY recipient_id
            """,
            (body.list_id,),
        ).fetchall()
        buf = io.StringIO()
        writer = csv.DictWriter(buf, fieldnames=["recipient_id", "email", "display_name", "delivery_status"])
        writer.writeheader()
        writer.writerows(rows)
        record(conn, request, "export", target, "allowed", row_count=len(rows), **log)
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{body.list_id}.csv"'},
    )


def require_maintainer(conn: psycopg.Connection, request: Request, authorization: Optional[str], action: str, target_ref: str) -> str:
    """保守担当者の本人確認。ここを通っても、作業番号が合わなければ何もできない。"""
    scheme, _, encoded = (authorization or "").partition(" ")
    try:
        account_id, sep, password = base64.b64decode(encoded, validate=True).decode("utf-8").partition(":")
    except (binascii.Error, UnicodeDecodeError):
        account_id, sep, password = "", "", ""
    if scheme.lower() != "basic" or not sep or len(account_id) > 64 or len(password) > 128:
        deny(conn, request, 401, "maintenance_login_required", action, target_ref, reason="no_credentials")
    account = conn.execute(
        "SELECT account_id, password_hash FROM maintenance_accounts WHERE account_id = %s", (account_id,)
    ).fetchone()
    if not verify_password(password, account["password_hash"] if account else None):
        deny(
            conn, request, 401, "maintenance_login_required", action, target_ref,
            reason="bad_credentials", actor=account["account_id"] if account else None,
        )
    return account["account_id"]


@app.get("/api/maintenance/{env_code}/{operation}")
def maintenance(
    request: Request,
    operation: Literal["status", "recipients"],
    env_code: str = Path(pattern=r"^[a-z0-9-]{1,32}$"),
    authorization: Optional[str] = Header(default=None),
    x_work_order: Optional[str] = Header(default=None),
):
    work_no = x_work_order if x_work_order and re.fullmatch(r"[A-Z0-9-]{1,32}", x_work_order) else None
    action, target = f"maintenance_{operation}", f"{env_code}#{work_no or 'none'}"
    with get_conn() as conn:
        account_id = require_maintainer(conn, request, authorization, action, target)
        # アカウントそのものは権限を持たない。担当者・環境・操作・期限がすべて合う作業がある間だけ通す。
        order = conn.execute(
            """
            SELECT work_no FROM maintenance_work_orders
            WHERE work_no = %s AND assignee_id = %s AND env_code = %s AND %s = ANY (allowed_operations)
              AND starts_at <= now() AND now() < ends_at
            """,
            (work_no, account_id, env_code, operation),
        ).fetchone()
        if not order:
            deny(conn, request, 403, "work_order_not_valid", action, target, reason="work_order", actor=account_id)
        if operation == "status":
            result = conn.execute(
                "SELECT env_code, queue_depth, worker_state FROM environments WHERE env_code = %s", (env_code,)
            ).fetchone()
            row_count = None
        else:
            items = conn.execute(
                """
                SELECT r.recipient_id, r.email, r.delivery_status
                FROM recipients r JOIN delivery_lists l ON l.list_id = r.list_id
                WHERE l.env_code = %s ORDER BY r.recipient_id
                """,
                (env_code,),
            ).fetchall()
            result = {"env_code": env_code, "count": len(items), "items": items}
            row_count = len(items)
        record(conn, request, action, target, "allowed", actor=account_id, row_count=row_count)
    return {"account_id": account_id, "operation": operation, "work_order": order["work_no"], "result": result}
