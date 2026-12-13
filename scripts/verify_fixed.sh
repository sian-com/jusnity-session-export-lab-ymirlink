#!/usr/bin/env bash
# solution ブランチ（修正済みの構成）専用：4つの層をそれぞれ独立に確かめる。
# 何度流しても同じ結果になる（毎回ログインし直し、検証用の作業番号は終わりに消す）。
# 終了コード 0＝すべて合格 / 1＝不合格 / 2＝環境の問題で判定できない
set -euo pipefail

cd "$(dirname "$0")/.."

python3 - "${LAB_PORT:-25300}" "${LAB_ALT_PORT:-25301}" <<'PY'
import base64
import concurrent.futures
import csv
import io
import json
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.request

PORT_A, PORT_B = sys.argv[1], sys.argv[2]
ADDR = {"A": "198.51.100.10", "B": "203.0.113.50"}
BASE = {"A": f"http://127.0.0.1:{PORT_A}", "B": f"http://127.0.0.1:{PORT_B}"}
OFFICE, OTHER = "LabOfficeTerminal/1.0", "LabOtherTerminal/9.9"
COOKIE = "lab_admin_session"
MARKER = "@example.invalid"
PASSWORDS = {
    "op_yamada": "demo-pass-yamada", "op_sato": "demo-pass-sato", "viewer_suzuki": "demo-pass-suzuki",
    "staff_tanaka": "demo-pass-tanaka", "staff_ito": "demo-pass-ito", "shared-maint-qa": "demo-pass-shared-maint",
}


def stop(code, msg):
    print(msg, file=sys.stderr)
    sys.exit(code)


def check(cond, msg):
    if not cond:
        stop(1, f"FAIL: {msg}")


def run(*cmd, stdin=None):
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=60)


def db(sql):
    p = run("docker", "compose", "exec", "-T", "db", "psql", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "delivery_console", "-qtA", "-c", sql)
    if p.returncode != 0:
        stop(2, f"ERROR: DB を参照できません: {p.stderr.strip()}")
    return p.stdout.strip()


def http(side, method, path, *, ua=OFFICE, token=None, body=None, headers=None, basic=None):
    req = urllib.request.Request(BASE[side] + path, method=method)
    req.add_header("User-Agent", ua)
    if token:
        req.add_header("Cookie", f"{COOKIE}={token}")
    if basic:
        req.add_header("Authorization", "Basic " + base64.b64encode(f"{basic}:{PASSWORDS[basic]}".encode()).decode())
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, data=data, timeout=10) as r:
            return r.status, r.read().decode("utf-8"), r.headers
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8"), e.headers
    except OSError as e:
        stop(2, f"ERROR: {method} {path} に接続できません: {e}")


# 送ったリクエストごとに、残るはずの記録を積んでいく（最後に記録の表と1対1で比べる）
expected = []
seen_secrets = []


def expect(side, actor, action, target, decision, reason=None, sess=None, rows=None, alert=None):
    expected.append((actor, action, target, decision, reason, sess, ADDR[side], rows, alert))


def login(user, side="A", ua=OFFICE):
    st, _, h = http(side, "POST", "/api/login", ua=ua, body={"login_id": user, "password": PASSWORDS[user]})
    check(st == 200, f"{user} が正しいパスワードでログインできない（HTTP {st}）")
    cookie = h.get("Set-Cookie", "")
    check("httponly" in cookie.lower() and "samesite=strict" in cookie.lower(), "セッションの Cookie の属性が足りない")
    token = cookie.split(f"{COOKIE}=", 1)[1].split(";", 1)[0]
    seen_secrets.append(token)
    expect(side, user, "login", "console", "allowed", sess=token)
    return token


def view(token, user, side="A", ua=OFFICE, headers=None, want=200, reason=None, alert=None):
    st, text, _ = http(side, "GET", "/api/admin/overview", ua=ua, token=token, headers=headers)
    check(st == want, f"管理画面の閲覧が HTTP {want} にならない（受け口{side}・{ua}・HTTP {st}）")
    if want == 200:
        d = json.loads(text)
        check(d["login_id"] == user, "別の利用者の画面が返った")
        expect(side, user, "view", "overview", "allowed", sess=token, rows=len(d["lists"]))
    else:
        check(json.loads(text) == {"detail": "login_required"}, f"拒否の応答に余分な内容がある: {text[:120]}")
        expect(side, user, "view", "overview", "denied", reason, sess=token, alert=alert)


def permit(token, user, list_id="L-101", purpose="delivery_check", password=None, want=201, reason=None, alert=None):
    st, text, _ = http("A", "POST", "/api/export-permits", token=token,
                       body={"password": password or PASSWORDS[user], "list_id": list_id, "purpose": purpose})
    check(st == want, f"出力許可の発行が HTTP {want} にならない（HTTP {st}）")
    expect("A", user, "export_permit", f"{list_id}:{purpose}", "allowed" if want == 201 else "denied", reason, sess=token, alert=alert)
    if want != 201:
        check("permit" not in json.loads(text), "拒否の応答に出力許可が入っている")
        return None
    value = json.loads(text)["permit"]
    seen_secrets.append(value)
    return value


def export(token, user, value, list_id="L-101", purpose="delivery_check", want=200, rows=5, reason="permit_invalid"):
    st, text, h = http("A", "POST", "/api/exports/recipients", token=token, body={"list_id": list_id, "purpose": purpose},
                       headers={"X-Export-Permit": value} if value else None)
    check(st == want, f"CSV出力が HTTP {want} にならない（{list_id}・{purpose}・HTTP {st}）")
    if want == 200:
        got = list(csv.DictReader(io.StringIO(text)))
        check(len(got) == rows and all(MARKER in r["email"] for r in got), f"CSV の件数か中身が違う（{len(got)}件）")
        check(h.get("Cache-Control") == "no-store", "CSV に Cache-Control: no-store が無い")
        expect("A", user, "export", f"{list_id}:{purpose}", "allowed", sess=token, rows=rows)
    else:
        check(MARKER not in text, "拒否の応答に配信先が入っている")
        expect("A", user, "export", f"{list_id}:{purpose}", "denied", reason, sess=token)


def maint(account, env, operation, work_no=None, want=200, reason="work_order", rows=None, actor="same"):
    st, text, _ = http("A", "GET", f"/api/maintenance/{env}/{operation}", basic=account,
                       headers={"X-Work-Order": work_no} if work_no else None)
    check(st == want, f"保守の窓口が HTTP {want} にならない（{account}・{env}・{operation}・{work_no}・HTTP {st}）")
    if want == 200:
        d = json.loads(text)
        check(d["account_id"] == account and d["result"]["env_code"] == env, "保守の応答の担当者か環境が違う")
        if operation == "recipients":
            check(d["result"]["count"] == rows and text.count(MARKER) == rows, "保守の応答の件数が違う")
    else:
        check("result" not in json.loads(text) and MARKER not in text, "拒否の応答に結果が入っている")
    expect("A", account if actor == "same" else actor, f"maintenance_{operation}", f"{env}#{work_no or 'none'}",
           "allowed" if want == 200 else "denied", None if want == 200 else reason, rows=rows)


print(f"=== [0] 起動の確認 ({BASE['A']}/ready) ===")
for _ in range(40):
    try:
        with urllib.request.urlopen(BASE["A"] + "/ready", timeout=2) as r:
            d = json.loads(r.read())
        if d.get("service") == "jusnity-session-export-lab" and d.get("recipients_seeded") == 12:
            break
    except (OSError, ValueError):
        pass
    time.sleep(1)
else:
    stop(2, "ERROR: jusnity-session-export-lab が起動していません")
if d.get("variant") != "hardened-solution":
    stop(1, f"FAIL: solution の構成ではありません（variant={d.get('variant')}）")
start_id = int(db("SELECT coalesce(max(log_id), 0) FROM operation_logs"))

print("=== [1] 層1 セッションの利用環境との結び付け ===")
s = login("op_yamada")
view(s, "op_yamada")
view(s, "op_yamada", side="B", want=401, reason="session_env_changed", alert="session_env_changed")  # 接続元だけが違う
view(s, "op_yamada", want=401, reason="session_revoked")  # 失効済み：元の環境からも使えない
s = login("op_yamada")
view(s, "op_yamada", ua=OTHER, want=401, reason="session_env_changed", alert="session_env_changed")  # 端末名だけが違う
view(s, "op_yamada", want=401, reason="session_revoked")
s = login("op_yamada")
# 利用者が付けた接続元の値は gateway が上書きするので、照合には使われない
view(s, "op_yamada", side="B", headers={"X-Lab-Client-Addr": ADDR["A"]}, want=401, reason="session_env_changed", alert="session_env_changed")
# 他の窓口（出力許可・CSV出力・ログアウト）も同じ照合を通る
for method, path, body, action, target in [
    ("POST", "/api/export-permits", {"password": PASSWORDS["op_yamada"], "list_id": "L-101", "purpose": "delivery_check"}, "export_permit", "L-101:delivery_check"),
    ("POST", "/api/exports/recipients", {"list_id": "L-101", "purpose": "delivery_check"}, "export", "L-101:delivery_check"),
    ("POST", "/api/logout", {}, "logout", "console"),
]:
    s = login("op_yamada")
    st, text, _ = http("B", method, path, token=s, body=body)
    check(st == 401 and MARKER not in text, f"{path} が別の接続元を拒否しない（HTTP {st}）")
    expect("B", "op_yamada", action, target, "denied", "session_env_changed", sess=s, alert="session_env_changed")
    view(s, "op_yamada", want=401, reason="session_revoked")
# 接続元が変わった正規の利用者は、再ログインで復帰できる
s = login("op_yamada", side="B", ua=OTHER)
view(s, "op_yamada", side="B", ua=OTHER)
st, _, _ = http("B", "POST", "/api/logout", ua=OTHER, token=s, body={})
check(st == 200, "ログアウトできない")
expect("B", "op_yamada", "logout", "console", "allowed", sess=s)
view(s, "op_yamada", side="B", ua=OTHER, want=401, reason="session_revoked")
st, _, _ = http("A", "GET", "/api/admin/overview")
check(st == 401, "セッションなしで管理画面が返った")
expect("A", None, "view", "overview", "denied", "no_session")
print("PASS [1]: 接続元・端末名のどちらが違っても拒否して失効させ、再ログインで復帰できる")

print("=== [2] 層2 CSV出力直前の追加認証（すべて発行時と同じ環境のセッションで確かめる） ===")
s = login("op_yamada")
export(s, "op_yamada", None, want=403)  # 許可なし
export(s, "op_yamada", secrets.token_urlsafe(32), want=403)  # でたらめな許可
permit(s, "op_yamada", password="wrong-password", want=403, reason="bad_credentials")
p = permit(s, "op_yamada")
export(s, "op_yamada", p, purpose="unsubscribe_sync", want=403)  # 別の用途
export(s, "op_yamada", p, list_id="L-102", want=403)  # 別の配信リスト
s2 = login("op_yamada")
export(s2, "op_yamada", p, want=403)  # 同じ利用者の別のセッション
export(s, "op_yamada", p)  # 正しい使い方：1回だけ通る
export(s, "op_yamada", p, want=403)  # 使い回し
p = permit(s, "op_yamada", list_id="L-102", purpose="unsubscribe_sync")
export(s, "op_yamada", p, list_id="L-102", purpose="unsubscribe_sync", rows=3)
# 期限切れ：有効期間が60秒以内であることを確かめ、期限だけを過去にずらして試す
p = permit(s, "op_yamada")
latest = "permit_id = (SELECT max(permit_id) FROM export_permits)"
check(db(f"SELECT expires_at - issued_at <= interval '60 seconds' AND expires_at > now() FROM export_permits WHERE {latest}") == "t", "出力許可の有効期間が60秒以内でない")
db(f"UPDATE export_permits SET issued_at = issued_at - interval '2 minutes', expires_at = expires_at - interval '2 minutes' WHERE {latest}")
export(s, "op_yamada", p, want=403)
# 同じ許可を同時に送っても、通るのは1件だけ
p = permit(s, "op_yamada")
def race(_):
    return http("A", "POST", "/api/exports/recipients", token=s, body={"list_id": "L-101", "purpose": "delivery_check"}, headers={"X-Export-Permit": p})[0]
with concurrent.futures.ThreadPoolExecutor(4) as ex:
    codes = sorted(ex.map(race, range(4)))
check(codes == [200, 403, 403, 403], f"同時に送った同じ許可が1件だけにならない: {codes}")
race_at = len(expected)
expect("A", "op_yamada", "export", "L-101:delivery_check", "allowed", sess=s, rows=5)
for _ in range(3):
    expect("A", "op_yamada", "export", "L-101:delivery_check", "denied", "permit_invalid", sess=s)
# 役割と環境の確認も残っている
v = login("viewer_suzuki")
permit(v, "viewer_suzuki", want=403, reason="role_or_env")
export(v, "viewer_suzuki", None, want=403, reason="role_or_env")
permit(s, "op_yamada", list_id="L-201", want=403, reason="role_or_env")
# 再認証を3回続けて間違えたセッションは失効する
permit(s2, "op_yamada", password="wrong-password", want=403, reason="bad_credentials")
permit(s2, "op_yamada", password="wrong-password", want=403, reason="bad_credentials")
permit(s2, "op_yamada", password="wrong-password", want=401, reason="reauth_limit", alert="reauth_limit")
view(s2, "op_yamada", want=401, reason="session_revoked")
print("PASS [2]: 許可なし・別用途・別リスト・別セッション・使い回し・期限切れ・同時送信を拒否し、正しい出力は1回だけ通る")

print("=== [3] 層3 保守権限の作業時限定付与（管理画面のセッションを使わずに確かめる） ===")
RUN = "WO-V" + secrets.token_hex(4).upper()
def add_order(suffix, starts, ends, assignee="staff_tanaka", env="env-north", ops="{status}", approver="lead_kobayashi"):
    return (f"INSERT INTO maintenance_work_orders VALUES ('{RUN}-{suffix}', '{assignee}', '{env}', '{ops}', '{approver}', "
            f"now() + interval '{starts}', now() + interval '{ends}')")
try:
    check(db("SELECT count(*) FROM maintenance_accounts WHERE account_id ILIKE '%shared%' OR display_name LIKE '%共通%'") == "0", "共通の保守アカウントが残っている")
    db(add_order("OK", "-1 minute", "10 minutes"))
    db(add_order("PAST", "-2 hours", "-1 second"))
    db(add_order("NEXT", "1 hour", "2 hours"))
    db(add_order("WIDE", "-1 minute", "10 minutes", assignee="staff_ito", env="env-south", ops="{status,recipients}"))
    for env in ("env-north", "env-south"):
        maint("shared-maint-qa", env, "status", want=401, reason="bad_credentials", actor=None)
        maint("shared-maint-qa", env, "recipients", f"{RUN}-OK", want=401, reason="bad_credentials", actor=None)
    maint("staff_tanaka", "env-north", "status", f"{RUN}-OK")  # 正しい使い方
    maint("staff_ito", "env-south", "recipients", f"{RUN}-WIDE", rows=4)
    maint("staff_tanaka", "env-north", "status", want=403)  # 作業番号なし
    maint("staff_tanaka", "env-north", "status", f"{RUN}-NONE", want=403)  # 存在しない番号
    maint("staff_tanaka", "env-south", "status", f"{RUN}-OK", want=403)  # 対象外の環境
    maint("staff_tanaka", "env-north", "recipients", f"{RUN}-OK", want=403)  # 許可されていない操作
    maint("staff_ito", "env-north", "status", f"{RUN}-OK", want=403)  # 担当者ではない
    maint("staff_tanaka", "env-north", "status", f"{RUN}-PAST", want=403)  # 期限切れ
    maint("staff_tanaka", "env-north", "status", f"{RUN}-NEXT", want=403)  # 開始前
    # 使えていた作業番号が、期限が来ただけで使えなくなる
    db(add_order("SHORT", "-1 minute", "4 seconds"))
    maint("staff_tanaka", "env-north", "status", f"{RUN}-SHORT")
    time.sleep(5)
    maint("staff_tanaka", "env-north", "status", f"{RUN}-SHORT", want=403)
    # 自分で承認した作業と、24時間を超える作業は登録できない
    for label, sql in [("自己承認", add_order("SELF", "0 hours", "1 hour", approver="staff_tanaka")), ("24時間超", add_order("LONG", "0 hours", "25 hours"))]:
        p_ = run("docker", "compose", "exec", "-T", "db", "psql", "-v", "VERBOSITY=sqlstate", "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", "delivery_console", "-qtA", "-c", sql)
        check(p_.returncode != 0 and "23514" in p_.stderr, f"{label}の作業を登録できてしまう")
finally:
    db(f"DELETE FROM maintenance_work_orders WHERE work_no LIKE '{RUN}-%'")
print("PASS [3]: 共通アカウントは使えず、担当者・環境・操作・期限がすべて合う作業番号がある間だけ通る")

print("=== [4] 層4 セッション単位の操作追跡 ===")
raw = db("SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor, action, target_ref, decision, reason, session_ref, client_addr, row_count, alert_kind "
         f"FROM operation_logs WHERE log_id > {start_id} ORDER BY log_id) t")
actual = [tuple(r.values()) for r in json.loads(raw)]
check(len(actual) == len(expected), f"記録の件数が違う（期待 {len(expected)}件、実際 {len(actual)}件。他の操作を止めてから流し直す）")
# 同時に送った4件だけは順番が決まらないので、並べ替えてから比べる
actual[race_at:race_at + 4] = sorted(actual[race_at:race_at + 4], key=lambda r: r[3])
refs = {}
for i, (want, got) in enumerate(zip(expected, actual)):
    check(want[:5] + want[6:] == got[:5] + got[6:], f"{i + 1}件目の記録が違う\n  期待 {want[:5] + want[6:]}\n  実際 {got[:5] + got[6:]}")
    if want[5] is None:
        check(got[5] is None, f"{i + 1}件目：セッションの無い操作に識別子が付いている")
    else:
        check(got[5] and len(got[5]) == 32 and refs.setdefault(want[5], got[5]) == got[5], f"{i + 1}件目：同じセッションの識別子がそろわない")
check(len(set(refs.values())) == len(refs), "別のセッションに同じ識別子が付いている")
# 同じセッションの接続元の変化を、記録だけから取り出せる
moved = int(db(f"SELECT count(*) FROM (SELECT session_ref FROM operation_logs WHERE log_id > {start_id} AND session_ref IS NOT NULL GROUP BY session_ref HAVING count(DISTINCT client_addr) > 1) t"))
check(moved == 5, f"接続元が変わったセッションが5件にならない（{moved}件）")
logs = run("docker", "compose", "logs", "--no-color", "api", "gateway")
check(logs.returncode == 0, "コンテナのログを読めない")
for secret in [*seen_secrets, *PASSWORDS.values(), "wrong-password", MARKER]:
    check(secret not in raw and secret not in logs.stdout + logs.stderr, "セッションの値・パスワード・出力許可・配信先のどれかが記録に残っている")
check(db(f"SELECT count(*) FROM operation_logs o WHERE session_ref IN (SELECT left(token_sha256, 32) FROM admin_sessions)") == "0", "記録の識別子が DB の照合値と同じになっている")
print(f"PASS [4]: {len(actual)}件の操作が1対1で記録され、セッションの値・パスワード・出力許可・配信先は残っていない")

print("=== [5] 土台：アプリ用ロールの権限・公開ポート・実行ユーザー ===")
probe = r'''
import os, sys, psycopg
denied = [
    "UPDATE maintenance_work_orders SET ends_at = now() + interval '1 hour' WHERE work_no = 'WO-0901'",
    "INSERT INTO maintenance_work_orders SELECT 'WO-X', assignee_id, env_code, allowed_operations, approved_by, starts_at, ends_at FROM maintenance_work_orders LIMIT 1",
    "INSERT INTO maintenance_accounts VALUES ('x', 'x', 'x')",
    "UPDATE admin_sessions SET issued_client_addr = 'x'",
    "UPDATE export_permits SET expires_at = now()",
    "DELETE FROM export_permits",
    "SELECT 1 FROM operation_logs LIMIT 1",
    "UPDATE operation_logs SET decision = 'allowed'",
    "DELETE FROM operation_logs",
]
with psycopg.connect(os.environ["DATABASE_URL"], autocommit=True) as conn:
    if conn.execute("SELECT rolsuper FROM pg_roles WHERE rolname = current_user").fetchone()[0]:
        sys.exit("アプリ用ロールが superuser")
    for q in denied:
        try:
            with conn.transaction(force_rollback=True):
                conn.execute(q)
        except psycopg.Error as e:
            if e.sqlstate == "42501":
                continue
            sys.exit(f"想定外の SQLSTATE {e.sqlstate}: {q}")
        sys.exit(f"拒否されるはずの操作が通った: {q}")
uid = [l.split()[1] for l in open("/proc/1/status") if l.startswith("Uid:")][0]
if uid == "0":
    sys.exit("api が root で動いている")
print("probe-ok")
'''
p_ = run("docker", "compose", "exec", "-T", "api", "python3", "-", stdin=probe)
check(p_.returncode == 0 and p_.stdout.strip() == "probe-ok", f"土台の検査: {(p_.stdout + p_.stderr).strip()[-300:]}")
published = {}
for svc in ("db", "api", "gateway"):
    cid = run("docker", "compose", "ps", "-q", svc).stdout.strip()
    check(cid, f"{svc} のコンテナがない")
    ports = json.loads(run("docker", "inspect", "-f", "{{json .NetworkSettings.Ports}}", cid).stdout)
    published[svc] = sorted((b["HostIp"], b["HostPort"]) for bs in ports.values() for b in (bs or []))
check(published == {"db": [], "api": [], "gateway": sorted([("127.0.0.1", PORT_A), ("127.0.0.1", PORT_B)])}, f"公開ポートが想定と違う: {published}")
print("PASS [5]: 作業番号の登録・期限の変更・記録の改ざんは 42501 で拒否、公開は 127.0.0.1 の2つの受け口だけ")
print("ALL FIXED VERIFICATION CHECKS PASSED")
PY
