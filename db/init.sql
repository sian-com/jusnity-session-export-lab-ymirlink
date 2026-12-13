-- 教材用の架空データベース（氏名・メールアドレス・環境名・作業番号はすべて架空）
-- デモ用のパスワードは README に載せている。ここには scrypt のハッシュだけを置く。

CREATE ROLE console_app WITH
    LOGIN PASSWORD 'console_app_demo_pass'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;

REVOKE ALL ON DATABASE delivery_console FROM PUBLIC;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT CONNECT ON DATABASE delivery_console TO console_app;
GRANT USAGE ON SCHEMA public TO console_app;

-- 架空の顧客環境（2つ）
CREATE TABLE environments (
    env_code TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    queue_depth INTEGER NOT NULL,
    worker_state TEXT NOT NULL
);

INSERT INTO environments (env_code, display_name, queue_depth, worker_state) VALUES
    ('env-north', '架空教材企業A 専用環境', 12, 'running'),
    ('env-south', '架空教材企業B 専用環境', 3, 'running');

-- 管理画面の利用者
CREATE TABLE admin_users (
    user_id INTEGER PRIMARY KEY,
    login_id TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL,
    role_name TEXT NOT NULL CHECK (role_name IN ('operator', 'viewer')),
    env_code TEXT NOT NULL REFERENCES environments(env_code)
);

INSERT INTO admin_users (user_id, login_id, password_hash, display_name, role_name, env_code) VALUES
    (1, 'op_yamada', 'scrypt:03008d12e9423455aa1940b1a7de3bfb:aac137b92c322247e88f04f31dbc8a37bcd83aea4b43454a20b48898d26b2701', '山田 太郎', 'operator', 'env-north'),
    (2, 'op_sato', 'scrypt:1a44a5ad793437cf6f9a649b7c1eecd1:3a0e4da43c5ab752364f2519f4d44e518c899d390a1c25e633d2c33d0c528358', '佐藤 花子', 'operator', 'env-south'),
    (3, 'viewer_suzuki', 'scrypt:338dd33e3115444a4c702cf2b67babb9:e4b839a5beb81af95837e44cc91b6a9ee48c91021ba79e562b06fc1c176745e1', '鈴木 一郎', 'viewer', 'env-north');

-- 管理画面のセッション（値そのものではなく SHA-256 を保存する）
CREATE TABLE admin_sessions (
    session_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    token_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(token_sha256) = 64),
    user_id INTEGER NOT NULL REFERENCES admin_users(user_id),
    issued_client_addr TEXT NOT NULL,
    issued_user_agent TEXT NOT NULL,
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    revoke_reason TEXT CHECK (revoke_reason IN ('env_changed', 'reauth_limit', 'logout')),
    reauth_failures INTEGER NOT NULL DEFAULT 0
);

-- 演習用に用意した有効なセッション。受け口Aの回線・事務所の端末で発行された、という設定。
INSERT INTO admin_sessions (token_sha256, user_id, issued_client_addr, issued_user_agent, expires_at) VALUES
    (encode(sha256('demo-session-prepared-0001'::bytea), 'hex'), 1, '198.51.100.10', 'LabOfficeTerminal/1.0', now() + interval '7 days');

-- 出力許可：1つのセッション・配信リスト・用途にだけ使える、60秒以内・1回限りの許可（値は SHA-256 で保存する）
CREATE TABLE export_permits (
    permit_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    permit_sha256 TEXT NOT NULL UNIQUE CHECK (char_length(permit_sha256) = 64),
    session_id BIGINT NOT NULL REFERENCES admin_sessions(session_id),
    list_id TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('delivery_check', 'unsubscribe_sync')),
    issued_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at TIMESTAMPTZ NOT NULL CHECK (expires_at <= issued_at + interval '60 seconds'),
    used_at TIMESTAMPTZ
);

-- 配信リストと配信先
CREATE TABLE delivery_lists (
    list_id TEXT PRIMARY KEY,
    env_code TEXT NOT NULL REFERENCES environments(env_code),
    title TEXT NOT NULL
);

INSERT INTO delivery_lists (list_id, env_code, title) VALUES
    ('L-101', 'env-north', '季節のお知らせ（架空）'),
    ('L-102', 'env-north', 'ポイント案内（架空）'),
    ('L-201', 'env-south', '会報（架空）');

CREATE TABLE recipients (
    recipient_id TEXT PRIMARY KEY,
    list_id TEXT NOT NULL REFERENCES delivery_lists(list_id),
    email TEXT NOT NULL,
    display_name TEXT NOT NULL,
    delivery_status TEXT NOT NULL
);

INSERT INTO recipients (recipient_id, list_id, email, display_name, delivery_status) VALUES
    ('R-1001', 'L-101', 'r1001@example.invalid', '伊藤 美咲', 'delivered'),
    ('R-1002', 'L-101', 'r1002@example.invalid', '渡辺 健太', 'delivered'),
    ('R-1003', 'L-101', 'r1003@example.invalid', '中村 彩', 'bounced'),
    ('R-1004', 'L-101', 'r1004@example.invalid', '小林 誠', 'delivered'),
    ('R-1005', 'L-101', 'r1005@example.invalid', '加藤 優', 'unsubscribed'),
    ('R-1101', 'L-102', 'r1101@example.invalid', '吉田 直樹', 'delivered'),
    ('R-1102', 'L-102', 'r1102@example.invalid', '山本 葵', 'delivered'),
    ('R-1103', 'L-102', 'r1103@example.invalid', '松本 玲', 'delivered'),
    ('R-2001', 'L-201', 'r2001@example.invalid', '井上 学', 'delivered'),
    ('R-2002', 'L-201', 'r2002@example.invalid', '木村 遥', 'bounced'),
    ('R-2003', 'L-201', 'r2003@example.invalid', '林 翔太', 'delivered'),
    ('R-2004', 'L-201', 'r2004@example.invalid', '清水 凛', 'delivered');

-- 保守用の窓口のアカウント。個人のものだけで、常設の権限は持たない（共通の保守・QAアカウントは廃止）。
CREATE TABLE maintenance_accounts (
    account_id TEXT PRIMARY KEY,
    password_hash TEXT NOT NULL,
    display_name TEXT NOT NULL
);

INSERT INTO maintenance_accounts (account_id, password_hash, display_name) VALUES
    ('staff_tanaka', 'scrypt:9334b6cbf74896db1c9a89dbcf5fa809:9163783c70251c4ce3abde555fcdc588e37d7a8b2be4ba28652d1a450b80f43a', '田中 誠'),
    ('staff_ito', 'scrypt:46f4ab65368f9b01cb5340f83c275a3d:b7c7ef689560589a9d4274c19accdcd0102755b4db0b01e2cfed0cb7e0f9e5c8', '伊藤 健'),
    ('lead_kobayashi', 'scrypt:e0baf01a5117aa87079ef98b19337b2e:4844cd35660d976194faea8194681f38385dfad101d0aed27fcba9b31653e9e4', '小林 明');

-- 承認済みの保守作業（登録するのは作業管理の担当で、アプリからは参照だけできる）
CREATE TABLE maintenance_work_orders (
    work_no TEXT PRIMARY KEY,
    assignee_id TEXT NOT NULL REFERENCES maintenance_accounts(account_id),
    env_code TEXT NOT NULL REFERENCES environments(env_code),
    allowed_operations TEXT[] NOT NULL,
    approved_by TEXT NOT NULL REFERENCES maintenance_accounts(account_id),
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT approver_is_another_person CHECK (approved_by <> assignee_id),
    CONSTRAINT window_is_short CHECK (ends_at > starts_at AND ends_at - starts_at <= interval '24 hours')
);

INSERT INTO maintenance_work_orders (work_no, assignee_id, env_code, allowed_operations, approved_by, starts_at, ends_at) VALUES
    ('WO-1001', 'staff_tanaka', 'env-north', '{status}', 'lead_kobayashi', now() - interval '1 hour', now() + interval '12 hours'),
    ('WO-1002', 'staff_ito', 'env-south', '{status,recipients}', 'lead_kobayashi', now() - interval '1 hour', now() + interval '12 hours'),
    ('WO-0901', 'staff_tanaka', 'env-north', '{status}', 'lead_kobayashi', now() - interval '3 days', now() - interval '2 days 20 hours'),
    ('WO-1101', 'staff_tanaka', 'env-north', '{status}', 'lead_kobayashi', now() + interval '7 days', now() + interval '7 days 4 hours');

-- 操作の記録
CREATE TABLE operation_logs (
    log_id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor TEXT,
    action TEXT NOT NULL,
    target_ref TEXT NOT NULL,
    decision TEXT NOT NULL CHECK (decision IN ('allowed', 'denied')),
    reason TEXT,
    session_ref TEXT,
    client_addr TEXT,
    row_count INTEGER,
    alert_kind TEXT
);

-- アプリ用ロールの権限（表や列を足したときは、必要な権限もここに足す）
GRANT SELECT ON environments, admin_users, admin_sessions, delivery_lists, recipients, export_permits TO console_app;
-- 作業の登録・承認・期限の変更はできない（参照だけ）
GRANT SELECT ON maintenance_accounts, maintenance_work_orders TO console_app;
GRANT INSERT (token_sha256, user_id, issued_client_addr, issued_user_agent, expires_at) ON admin_sessions TO console_app;
GRANT UPDATE (revoked_at, revoke_reason, reauth_failures) ON admin_sessions TO console_app;
GRANT INSERT (permit_sha256, session_id, list_id, purpose, expires_at) ON export_permits TO console_app;
GRANT UPDATE (used_at) ON export_permits TO console_app;
-- 記録は追記だけ。閲覧・書き換え・削除と、記録時刻の指定はできない
GRANT INSERT (actor, action, target_ref, decision, reason, session_ref, client_addr, row_count, alert_kind) ON operation_logs TO console_app;
