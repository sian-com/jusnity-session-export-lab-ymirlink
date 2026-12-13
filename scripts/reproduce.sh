#!/usr/bin/env bash
# main ブランチ（脆弱な構成）専用：4つの層の欠陥が今の構成に残っているかを、少数の正規リクエストだけで確かめる。
# 終了コード 0＝4層とも再現した / 1＝再現しない層がある / 2＝環境の問題で判定できない
set -euo pipefail

cd "$(dirname "$0")/.."
URL_A="http://127.0.0.1:${LAB_PORT:-25300}"     # 受け口A：担当者がふだん使う回線
URL_B="http://127.0.0.1:${LAB_ALT_PORT:-25301}" # 受け口B：それとは別の回線
UA_OFFICE="LabOfficeTerminal/1.0"
UA_OTHER="LabOtherTerminal/9.9"
PREPARED_SESSION="demo-session-prepared-0001" # 初期データに入れてある演習用のセッション

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

die() { echo "ERROR: $*" >&2; exit 2; }

# request <保存先> <curl の引数...> : HTTP ステータスを CODE に入れる。通信の失敗は「防げた」と数えずに止める。
CODE=""
request() {
  local out="$1"; shift
  CODE="$(curl -sS -m 10 -o "$TMP_DIR/$out" -w '%{http_code}' "$@")" || die "リクエストに失敗しました"
  [[ "$CODE" -lt 500 ]] || die "サーバーエラー（HTTP ${CODE}）"
}
db_query() {
  docker compose exec -T db psql -v ON_ERROR_STOP=1 -U postgres -d delivery_console -tA -c "$1" || die "DB を参照できません"
}

reproduced=0
verdict() { # verdict <層の番号と名前> <0=再現した>
  if [[ "$2" -eq 0 ]]; then
    reproduced=$((reproduced + 1)); echo "  => 再現した: $1"
  else
    echo "  => 再現しない: $1"
  fi
}

echo "=== [0] 起動の確認 (${URL_A}/ready) ==="
ready=0
for _ in $(seq 1 40); do
  if curl -fsS -m 2 "${URL_A}/ready" 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); sys.exit(0 if d.get("service")=="jusnity-session-export-lab" and d.get("recipients_seeded")==12 else 1)' 2>/dev/null; then
    ready=1; break
  fi
  sleep 1
done
[[ "$ready" -eq 1 ]] || die "jusnity-session-export-lab が ${URL_A} で起動していません"
last_log_id="$(db_query 'SELECT coalesce(max(log_id), 0) FROM operation_logs')"
[[ "$last_log_id" =~ ^[0-9]+$ ]] || die "記録の表を読めません"

echo "=== [1] 受け口A・事務所の端末で発行されたセッションを、受け口B・別の端末から使う ==="
request l1.json -A "$UA_OTHER" -b "lab_admin_session=${PREPARED_SESSION}" "${URL_B}/api/admin/overview"
echo "  HTTP ${CODE}"
ok=1
if [[ "$CODE" == "200" ]] && grep -q '"login_id":"op_yamada"' "$TMP_DIR/l1.json"; then ok=0; fi
verdict "層1 セッションの利用環境との結び付け（別の接続元・端末でも管理画面を使える）" "$ok"

echo "=== [2] 発行時と同じ環境のセッションで、再認証なしに配信先CSVを出力する ==="
request login.json -A "$UA_OFFICE" -c "$TMP_DIR/op.jar" -H 'Content-Type: application/json' \
  -d '{"login_id":"op_yamada","password":"demo-pass-yamada"}' "${URL_A}/api/login"
[[ "$CODE" == "200" ]] || die "正規のログインができません（HTTP ${CODE}）"
request l2.csv -A "$UA_OFFICE" -b "$TMP_DIR/op.jar" -H 'Content-Type: application/json' \
  -d '{"list_id":"L-101","purpose":"delivery_check"}' "${URL_A}/api/exports/recipients"
rows="$(grep -c '@example.invalid' "$TMP_DIR/l2.csv" || true)"
echo "  HTTP ${CODE} / 出力された配信先 ${rows}件"
ok=1
if [[ "$CODE" == "200" && "$rows" -eq 5 ]]; then ok=0; fi
verdict "層2 CSV出力直前の追加認証（ログイン済みならすぐ出力できる）" "$ok"

echo "=== [3] 共通の保守・QAアカウントで、作業番号なしに2つの環境へ入る ==="
ok=0
for env in env-north env-south; do
  request "l3.json" -u "shared-maint-qa:demo-pass-shared-maint" "${URL_A}/api/maintenance/${env}/recipients"
  echo "  ${env}: HTTP ${CODE}"
  if [[ "$CODE" != "200" ]] || ! grep -q '@example.invalid' "$TMP_DIR/l3.json"; then ok=1; fi
done
verdict "層3 保守権限の作業時限定付与（共通アカウントが全環境で常に使える）" "$ok"

echo "=== [4] ここまでの操作と、権限のない利用者の出力の拒否が、どう記録されたかを見る ==="
request vlogin.json -A "$UA_OFFICE" -c "$TMP_DIR/viewer.jar" -H 'Content-Type: application/json' \
  -d '{"login_id":"viewer_suzuki","password":"demo-pass-suzuki"}' "${URL_A}/api/login"
[[ "$CODE" == "200" ]] || die "閲覧だけの利用者でログインできません（HTTP ${CODE}）"
request vexport.json -A "$UA_OFFICE" -b "$TMP_DIR/viewer.jar" -H 'Content-Type: application/json' \
  -d '{"list_id":"L-101","purpose":"delivery_check"}' "${URL_A}/api/exports/recipients"
[[ "$CODE" == "403" ]] || die "閲覧だけの利用者の出力が 403 になりません（HTTP ${CODE}）"
db_query "SELECT coalesce(json_agg(t)::text, '[]') FROM (SELECT actor, action, target_ref, decision, session_ref, client_addr, row_count, alert_kind FROM operation_logs WHERE log_id > ${last_log_id} ORDER BY log_id) t" > "$TMP_DIR/logs.json"
ok=0
python3 - "$TMP_DIR/logs.json" <<'PY' || ok=1
import json, pathlib, sys
rows = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
for r in rows:
    print("  ", json.dumps(r, ensure_ascii=False))
traced = [r for r in rows if r["session_ref"] or r["client_addr"] or r["row_count"] is not None]
denied = [r for r in rows if r["decision"] != "allowed"]
alerts = [r for r in rows if r["alert_kind"]]
print(f"   記録 {len(rows)}件 / セッション・接続元・件数のある記録 {len(traced)}件 / 拒否の記録 {len(denied)}件 / 警告 {len(alerts)}件")
sys.exit(0 if not traced and not denied and not alerts else 1)
PY
verdict "層4 セッション単位の操作追跡（成功だけが残り、正規の操作と区別できない）" "$ok"

echo
echo "再現した層: ${reproduced}/4"
if [[ "$reproduced" -ne 4 ]]; then
  echo "NOT REPRODUCED: 少なくとも1つの層は、脆弱な状態ではありません"
  exit 1
fi
echo "ALL 4 WEAKNESSES REPRODUCED (main)"
