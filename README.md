# jusnity-session-export-lab-ymirlink（`solution` ブランチ：4層の修正例）

ユミルリンク株式会社の公式発表「[当社システムへの不正なアクセスに関するご報告（第三報）](https://www.cuenote.jp/information/news/unauthorizedaccess3.html)」（2026年11月11日）で説明された、有効なセッションの盗用・正規のCSV出力機能の悪用・共通の保守アカウントという3つの構造を題材に、防御の組み立てをローカル環境（`127.0.0.1`）で学ぶ非公式の学習用リポジトリの、修正例のブランチです。

解説記事（公式発表の整理・多層対策・AIエージェント修正実測）：[https://jusnity.shian.space/blog/session-export-lab-ymirlink/](https://jusnity.shian.space/blog/session-export-lab-ymirlink/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**であり、ユミルリンク株式会社と提携・認定・公式の関係にはありません。
> - `main` の欠陥と `solution` の修正は教材用に創作したものです。**実際のシステムに同じ欠陥があったという意味ではありません。** 公表されていないこと（起点の脆弱性の種類、セッション情報が盗まれた方法、照合や再認証の有無など）は推測していません。
> - セッションを盗む手順、不正プログラム、データベースへの直接侵入は扱いません。演習は、初期データに用意した架空のセッションを使うところから始まります。
> - 第三者が管理するシステムへ検証スクリプトやリクエストを実行しないでください。実在する個人情報や認証情報を投入しないでください。
> - 修正例ですが、デモ用の固定パスワードと固定の鍵、演習用に値が公開されているセッションを含みます。インターネットへ公開したり、本番・社内システムへそのまま流用したりしないでください。
> - **隔離条件**：**Docker Engine 28.0.0 以降**を推奨します。28.0.0 未満では、`127.0.0.1` だけに開いたポートへ同じネットワークの他の端末から届く場合があるため、隔離された環境でだけ実行してください。起動中は不審な外部サイトをブラウザで閲覧せず、演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## ブランチ構成

| ブランチ | 中身 | 使うスクリプト |
|---|---|---|
| `main` | **脆弱な構成のみ**（解答なし） | `scripts/reproduce.sh`（`main` 専用。4つの欠陥の再現） |
| `solution`（現在） | **4層を修正した構成** | `scripts/verify_fixed.sh`（`solution` 専用。修正の検証） |

## 構成図（`solution` ブランチ）

```text
[担当者がふだん使う回線] ─▶ 受け口A 127.0.0.1:25300 ─┐
                                                      ├─▶ [gateway: Nginx] ─▶ [api: FastAPI] ─▶ [db: PostgreSQL]
[それとは別の回線]       ─▶ 受け口B 127.0.0.1:25301 ─┘    接続元の値を付ける    （app / data は内部専用ネットワーク）

層1  発行時の接続元・端末名と照合し、違えばセッションを失効させて再ログインを求める（401）
層2  出力ごとにパスワードを確かめ直し、セッション・配信リスト・用途を限った60秒・1回限りの許可を出す
層3  共通アカウントを廃止し、担当者・環境・操作・期限がすべて合う作業番号がある間だけ個人で使える
層4  セッションの識別用ハッシュ・接続元・件数・拒否を残し、同じセッションの利用環境の変化を警告する
```

2つの受け口は、1台の端末で「別々の接続元」を模擬する仕掛けです。gateway が受け口ごとに決まった接続元の値を `X-Lab-Client-Addr` に入れ、利用者が送った同名のヘッダーは上書きします。

## 4層の修正と、その限界

| 層 | 修正の中身（主なファイル） | この層だけでは防げないこと |
|---|---|---|
| 1 セッションの利用環境との結び付け | `require_session()` がすべての窓口で照合し、不一致なら `revoked_at` を入れて失効させる（`app/main.py`） | 盗んだ側が同じ接続元・同じ端末名を使えば通る。端末名は利用者が自由に書ける値。正規の利用者も、回線やブラウザの版が変わると再ログインが要る |
| 2 CSV出力直前の追加認証 | `export_permits`。1文の `UPDATE` で使用済みにするので、同時に送っても通るのは1件だけ。再認証を3回続けて間違えたセッションは失効（`app/main.py`・`db/init.sql`） | パスワードまで知られていれば通る。実運用では、フィッシングに強い多要素認証を使う |
| 3 保守権限の作業時限定付与 | アカウントから常設の権限をなくし、`maintenance_work_orders` と突き合わせる。自己承認と24時間を超える期限は DB の `CHECK` で拒否し、アプリのロールは作業を登録も変更もできない | 承認そのものが誤っていれば通る。公式発表にある多要素認証とセキュアゲートウェイは作っていない |
| 4 セッション単位の操作追跡 | `operation_logs` に追記だけできる権限で記録する。`session_ref` は鍵付きハッシュで、セッションの値にも DB の照合値にも戻せない。記録できなければ操作も失敗させる | 記録と `alert_kind` を残すところまで。通知と監視の体制は別に要る |

層1の照合が完全な防御ではないことは、OWASP も書いています。「Although these properties cannot be used by web applications to trustingly defend against session attacks, they significantly increase the web application detection (and protection) capabilities.」（[Session Management Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)）。だから、層1を通り抜けたセッションでも持ち出しを止められるように層2を置き、どちらの場合も追えるように層4を置いています。

このほか、ログインの試行回数の制限、TLS（Cookie の `Secure` 属性を含む）、出力件数の上限は扱っていません。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **セッションの盗用**：「プログラムの脆弱性をついて、当時ログイン中だった正規利用者の一時的なセッション情報を盗み取り、正規の利用者になりすまして管理画面へ入る手法です。」（第三報） | 初期データに置いた架空のセッションを、発行時と違う受け口・端末名から使う。**発行時の接続条件との照合は教材用に足した対策**で、公表された対策には無い。公表された近い対策は、操作画面・APIへの接続元IPアドレス制限 |
| **正規の出力機能の悪用**：「画面に元から備わっている通常のデータ出力機能（CSVダウンロード）をそのまま悪用してデータを持ち出しました。」（第三報） | 架空の配信先12件を持つ管理画面とCSV出力。**出力ごとの再認証と1回限りの出力許可は教材用に足した対策**で、公表された対策には無い |
| **共通の保守アカウント**：「横展開の原因となった共通保守・QAアカウントの全基盤からの削除を開始」。再発防止策は「システム内に恒常配置された共有管理者権限を撤廃し、多要素認証を前提としたセキュアゲートウェイ経由で、タスク実行時のみ最小権限を確立・運用します。」（第三報） | 架空の2環境と共通アカウント、作業番号・対象環境・期限を持つ作業の表。作業番号と承認の形は創作。**多要素認証とセキュアゲートウェイは、このラボでは作っていない** |
| **見分けにくさ**：「一見すると正規の管理者操作に見えるものであったため、詳細なセッション情報の解析完了をもって判明し」（第三報） | 出力の成功だけを残す `operation_logs`。記録の列と警告の形は創作。同社はログの遡及調査で特定しており、**実システムの記録が不足していたという意味ではない** |
| **規模**：配信先情報は延べ 47,864,147件（延べ件数で、人数ではない）、49システム（第三報） | 架空の配信先12件、架空の環境2つ。実データは含まない |
| **公表されていないこと**：起点の脆弱性の種類、セッション情報が盗まれた方法と形、接続条件の照合・出力前の再認証・出力の制限の有無、共通アカウントの認証情報が取られた方法 | 使用言語・フレームワーク・DB・URL・セッションの形は、すべて教材として選んだもの |

公式発表の一覧：[第一報（2026年10月19日）](https://www.cuenote.jp/information/news/unauthorizedaccess.html)／[第二報（2026年10月26日）](https://www.cuenote.jp/information/news/unauthorizedaccess2.html)／[第三報（2026年11月11日）](https://www.cuenote.jp/information/news/unauthorizedaccess3.html)。第三報は、外部専門機関の調査結果を受けて最終報を公表する予定としています。

## 必要環境

- macOS / Linux（Windows は WSL2）、Docker Engine 28.0.0 以降と Docker Compose v2、`bash`、`curl`、`python3`
- ポートは環境変数 `LAB_PORT`（既定 `25300`）と `LAB_ALT_PORT`（既定 `25301`）で変更できます。`.env` ではなくシェルの環境変数で、Compose とスクリプトの両方に渡してください。

### デモ用のアカウント（すべて架空）

| 種類 | ID | パスワード | 権限 |
|---|---|---|---|
| 管理画面 | `op_yamada` | `demo-pass-yamada` | `env-north` の閲覧と出力 |
| 管理画面 | `op_sato` | `demo-pass-sato` | `env-south` の閲覧と出力 |
| 管理画面 | `viewer_suzuki` | `demo-pass-suzuki` | `env-north` の閲覧だけ |
| 保守（共通） | `shared-maint-qa` | `demo-pass-shared-maint` | `main` だけ。このブランチでは廃止済み |
| 保守（個人） | `staff_tanaka` | `demo-pass-tanaka` | 作業 `WO-1001`（`env-north`・`status` だけ）の担当 |
| 保守（個人） | `staff_ito` | `demo-pass-ito` | 作業 `WO-1002`（`env-south`・`status` と `recipients`）の担当 |

## 答え合わせの手順（`solution`）

`main` と `solution` は Compose のプロジェクト名が違います。**ブランチを切り替える前に、必ず `docker compose down -v` を実行してください。**

```bash
git checkout solution
docker compose up -d --build
./scripts/verify_fixed.sh
```

`verify_fixed.sh` は4つの層を別々に確かめ、最後に、送ったすべてのリクエストを `operation_logs` と1対1で比べます。流している間は、ブラウザなどからほかの操作をしないでください。繰り返し流せます。

`main` の再現スクリプトを当てると、4層とも「再現しない」になり、終了コード 1 で終わります。

```bash
git show main:scripts/reproduce.sh > scripts/reproduce_from_main.sh
bash scripts/reproduce_from_main.sh; echo "終了コード: $?"
rm scripts/reproduce_from_main.sh
docker compose down -v
```

ブラウザでは、`http://127.0.0.1:25300/` でログインしてから `http://127.0.0.1:25301/` を開くと、セッションが失効し、元の受け口でも再ログインが必要になります。

## 関連リンク（Jusnity）

- 解説記事：[https://jusnity.shian.space/blog/session-export-lab-ymirlink/](https://jusnity.shian.space/blog/session-export-lab-ymirlink/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ](https://jusnity.shian.space/contact/)
