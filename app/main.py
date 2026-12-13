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
import secrets
from typing import Literal, Optional

import psycopg
from fastapi import FastAPI, Header, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

DATABASE_URL = os.environ["DATABASE_URL"]
SESSION_COOKIE = "lab_admin_session"
SESSION_HOURS = 8
ADMIN_HTML = (pathlib.Path(__file__).parent / "admin.html").read_text(encoding="utf-8")

logger = logging.getLogger("delivery_console")
app = FastAPI(title="Delivery Console Demo", docs_url=None, redoc_url=None, openapi_url=None)


class LoginIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    login_id: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class ExportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    list_id: str = Field(min_length=1, max_length=32)
    purpose: Literal["delivery_check", "unsubscribe_sync"]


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


def require_session(conn: psycopg.Connection, request: Request) -> dict:
    token = request.cookies.get(SESSION_COOKIE, "")
    if not token or len(token) > 128:
        raise HTTPException(status_code=401, detail="login_required")
    row = conn.execute(
        """
        SELECT s.session_id, u.user_id, u.login_id, u.role_name, u.env_code
        FROM admin_sessions s
        JOIN admin_users u ON u.user_id = s.user_id
        WHERE s.token_sha256 = %s AND s.revoked_at IS NULL AND s.expires_at > now()
        """,
        (sha256_hex(token),),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="login_required")
    return row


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
    return {"status": "ok", "service": "jusnity-session-export-lab", "variant": "vulnerable-main", "recipients_seeded": cnt}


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
            raise HTTPException(status_code=401, detail="login_failed")
        token = secrets.token_urlsafe(32)
        conn.execute(
            """
            INSERT INTO admin_sessions (token_sha256, user_id, issued_client_addr, issued_user_agent, expires_at)
            VALUES (%s, %s, %s, %s, now() + make_interval(hours => %s))
            """,
            (sha256_hex(token), user["user_id"], client_addr(request), user_agent(request), SESSION_HOURS),
        )
    response.set_cookie(SESSION_COOKIE, token, httponly=True, samesite="strict", max_age=SESSION_HOURS * 3600, path="/")
    return {"login_id": user["login_id"]}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    token = request.cookies.get(SESSION_COOKIE, "")
    with get_conn() as conn:
        conn.execute(
            "UPDATE admin_sessions SET revoked_at = now() WHERE token_sha256 = %s AND revoked_at IS NULL",
            (sha256_hex(token),),
        )
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"status": "logged_out"}


@app.get("/api/admin/overview")
def overview(request: Request):
    with get_conn() as conn:
        session = require_session(conn, request)
        lists = conn.execute(
            """
            SELECT l.list_id, l.title, count(r.recipient_id) AS recipient_count
            FROM delivery_lists l LEFT JOIN recipients r ON r.list_id = l.list_id
            WHERE l.env_code = %s GROUP BY l.list_id, l.title ORDER BY l.list_id
            """,
            (session["env_code"],),
        ).fetchall()
    return {
        "login_id": session["login_id"],
        "role_name": session["role_name"],
        "env_code": session["env_code"],
        "client_addr": client_addr(request),
        "lists": lists,
    }


@app.post("/api/exports/recipients")
def export_recipients(body: ExportIn, request: Request):
    with get_conn() as conn:
        session = require_session(conn, request)
        if not find_exportable_list(conn, session, body.list_id):
            raise HTTPException(status_code=403, detail="export_not_allowed")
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
        conn.execute(
            "INSERT INTO operation_logs (actor, action, target_ref, decision) VALUES (%s, 'export', %s, 'allowed')",
            (session["login_id"], body.list_id),
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{body.list_id}.csv"'},
    )


def require_maintainer(conn: psycopg.Connection, authorization: Optional[str]) -> dict:
    scheme, _, encoded = (authorization or "").partition(" ")
    try:
        account_id, sep, password = base64.b64decode(encoded, validate=True).decode("utf-8").partition(":")
    except (binascii.Error, UnicodeDecodeError):
        account_id, sep, password = "", "", ""
    if scheme.lower() != "basic" or not sep or len(account_id) > 64 or len(password) > 128:
        raise HTTPException(status_code=401, detail="maintenance_login_required")
    account = conn.execute(
        "SELECT account_id, password_hash, standing_envs FROM maintenance_accounts WHERE account_id = %s",
        (account_id,),
    ).fetchone()
    if not verify_password(password, account["password_hash"] if account else None):
        raise HTTPException(status_code=401, detail="maintenance_login_required")
    return account


@app.get("/api/maintenance/{env_code}/{operation}")
def maintenance(
    env_code: str,
    operation: Literal["status", "recipients"],
    authorization: Optional[str] = Header(default=None),
    x_work_order: Optional[str] = Header(default=None),
):
    with get_conn() as conn:
        account = require_maintainer(conn, authorization)
        # アカウントに常設された環境なら、いつでも、どの作業でも通す。
        # 作業番号（X-Work-Order）は受け取れるが、maintenance_work_orders とは突き合わせていない。
        if env_code not in account["standing_envs"]:
            raise HTTPException(status_code=403, detail="maintenance_not_allowed")
        if operation == "status":
            result = conn.execute(
                "SELECT env_code, queue_depth, worker_state FROM environments WHERE env_code = %s", (env_code,)
            ).fetchone()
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
    return {"account_id": account["account_id"], "operation": operation, "work_order": x_work_order, "result": result}
