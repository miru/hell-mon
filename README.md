# hell-mon

nftables などのログを集計して、Web の画面で見るためのアプリ。ログの読み込みはリーダー（パーサー）に分けてあり、新しい形式はリーダーを足すだけで対応できる。

今あるのは **取り込み** と **画面（ダッシュボード）**: Mac に届いた helium のログを読み、正規化して SQLite に保存し、ブラウザで要約から 1 件の生の行まで掘り下げて見られる。画面が使う読み取り専用の API もある。外部向けの REST API（認証つき）と MCP サーバーはこれから作る。

![概観の画面](docs/screenshots/overview.png)

## 構成

| 場所 | 中身 |
|---|---|
| `crates/core` | 行の外枠のパーサー、正規化イベント `LogEvent`、`Parser` trait、フィクスチャの共通テスト |
| `readers/firewall` | カーネルログの遮断（`[UFW BLOCK]`、`[nft scanblock\|geoblock in\|out]`、`[nft portscan ban\|net]`） |
| `readers/auth` | SSH のログイン（`sshd-session`）と sudo |
| `readers/nginx` | nginx のアクセスログ（combined 形式） |
| `crates/hell-mon` | 本体。設定、ファイルの追従、SQLite への保存、集計の問い合わせ（`query.rs`）、画面と API のサーバー（`web.rs`）、コマンド |
| `web` | 画面。React + Vite + ECharts。ビルドした結果を本体のバイナリに埋め込む |
| `tools/gen-demo-logs.py` | 画面を試すための、作りもののログを書き出すスクリプト |

ログは helium-audit の rsyslog が Mac の `/Volumes/Data/helium-logs/YYYY/MM/DD/<プログラム名>.log` に書いている。1 行は `時刻 facility.severity タグ 本文` の形で、外枠を `crates/core` が分け、本文をプログラム名に合うリーダーが読む。hell-mon はこのフォルダを読むだけで、書き換えない。

## 使い方

```
cp config.example.toml config.toml   # database と root を環境に合わせる
cargo run --release -- ingest                # 今ある分を読んで終わる
cargo run --release -- ingest --follow       # 読み終えても終わらず、新しい行を待つ
cargo run --release -- parsers               # リーダーと、それぞれが出す項目の一覧
cargo run --release -- serve                 # 画面と API を http://127.0.0.1:8317 で配る
```

`serve` の前に画面を 1 回ビルドしておく（Node.js が要るのはビルドのときだけで、動かすときは要らない）:

```
cd web && npm ci && npm run build && cd ..
cargo build --release        # web/dist をバイナリに埋め込む
```

`ingest --follow` と `serve` は別々のプロセスで動かす。`serve` はデータベースを読むだけで、何も書かない。

- どこまで読んだかはファイルごとに SQLite に覚えていて、次は続きから読む。イベント、集計、読んだ位置は 1 つのトランザクションで書くので、途中で止めても二重に入らない
- リーダーが無いファイル（`audispd.log` など）は開かない。リーダーを足したあとで読ませれば、過去の分も先頭から取り込まれる
- 読めなかった行は `parse_errors` に残し、取り込みは止めない
- 元のログファイルは読み取り専用で開く。書き込みも、名前の変更も、削除もしない
- helium の rsyslog は同じ行が続くと `message repeated N times: [ … ]` の 1 行にまとめる。この行は中身を読み、同じイベントを N 件として保存する（時刻はまとめの行の時刻になる）

## 画面

`hell-mon serve` を動かして、ブラウザで `http://127.0.0.1:8317` を開く。

| 段 | 場所 | 見えるもの |
|---|---|---|
| 概観 | `/` | いま届いているログの流れ、種類ごとの件数と前の期間との比較、件数の移り変わり、多い送信元、狙われた宛先ポート、曜日と時刻の傾向、遮断の流れ、新しいイベント |
| 切り口 | `/?kind=sshd` など | 概観と同じ画面を、押した種類・ポート・項目で絞ったもの。種類を絞ると、その種類の項目（SSH のユーザー名、nginx のパスなど）の一覧が増える |
| 送信元 | `/ip/<アドレス>` | 1 つの送信元の横顔。初めて見た時刻、種類ごとの件数、触ったポート、SSH で試したユーザー名、nginx で要求したパス |
| イベント | `/events` | 条件に当てはまるイベントを 1 件ずつ。行を押すと項目と生の行を開く。「前後 5 分のすべてのログを見る」で、同じ時刻のほかのログと並べられる |

- 期間と絞り込みは URL に入るので、URL を残せば同じ表示に戻れる。ブラウザの「戻る」も効く
- 件数のグラフを横になぞると、その範囲に期間を絞る
- 右上の「ライブ」を押すと一時停止し、新着で表示が動かなくなる。もう一度押すと再開する
- OS の「視差効果を減らす」が有効なら、動きを止める。明るいテーマと暗いテーマは OS の設定に従う
- ログの中の文字列（ユーザー名、パス、User-Agent など）は外から来るので、画面は必ず文字として出し、HTML として解釈させない

本物のログが無い場所で画面を試すには、作りもののログを使う:

```
python3 tools/gen-demo-logs.py /tmp/demo-logs --days 7     # 例示用のアドレスだけで作る
# config.toml の root を /tmp/demo-logs に、database を別のファイルにして ingest と serve
```

### 外から開くとき

認証はまだ無い。既定ではこのマシンの中（127.0.0.1）からだけ開ける。Tailscale などの閉じた経路で別の端末から開くなら、`config.toml` に書く:

```toml
[server]
listen = "100.64.0.1:8317"              # 待ち受けるアドレス
allowed_hosts = ["mac.example.ts.net"]  # アドレスでなく名前で開くときだけ要る
```

`Host` ヘッダーがアドレスそのもの、`localhost`、`allowed_hosts` の名前のどれでもない要求は断る（悪意のあるページがブラウザ越しに読むのを防ぐため）。インターネットに直接は出さないこと。

## 画面が使う API

`/api/v1` の下にある。どれも GET だけで、読み取り専用。今は画面のための最小限で、認証、OpenAPI の文書、絞り込みの式は REST API を作るときに足す。

| パス | 中身 |
|---|---|
| `/summary` | 件数の合計、送信元アドレスの数、種類と動きごとの件数。それぞれ直前の同じ長さの期間の値も返す |
| `/aggregate` | 汎用の集計。`group_by`（3 つまで、カンマ区切り）、`bucket`（`auto` か秒数。付けると時系列）、`metric`（`count` か `unique_src_ips`）、`limit` |
| `/events` | イベントの一覧（新しい順）。`limit`（最大 1000）と `cursor`（前の結果の `next_cursor`） |
| `/events/{id}` | 1 件のイベント |
| `/entities/ip/{ip}` | 送信元の横顔 |
| `/sources` | リーダーと `attrs` の項目の宣言、取り込みの進み具合、読めなかった行 |
| `/stream` | 新しく保存されたイベント（Server-Sent Events）。1 秒に 1 回まで、1 回に 200 件まで |

- 期間: `range=24h`（`m` / `h` / `d`。今までの長さ）か、`from` と `to`（UNIX 時刻の秒）。既定は `range=24h`
- 絞り込み: `kind`、`action`、`src_ip`、`dst_port`、`proto`、`severity`、`dst_ip`、`q`（生の行に含まれる文字列）、`attr.<項目>`（例: `attr.status=404`）。どれも完全一致
- 切り口（`group_by`）: `kind`、`action`、`src_ip`、`dst_port`、`proto`、`severity`、`dst_ip`、`attr.<項目>`
- 件数は事前集計の表から読む。期間が 48 時間以内なら `rollup_1m`、90 日以内なら `rollup_1h`、それより長ければ `rollup_1d`。`attrs` の項目や `severity` などを使ったときだけ `events` を読む（応答の `table` に読んだ表が入る）
- 知らない項目や形の違う値は 400 で断り、`{"error": {"status": 400, "message": "…"}}` を返す

```
curl 'http://127.0.0.1:8317/api/v1/aggregate?range=7d&group_by=src_ip&kind=firewall&limit=5'
```

## 秘密のマスク

パスワード、トークン、API キーらしい部分は、行を読んだ直後に `***` に置き換える（`crates/core/src/redact.rs`）。リーダーも SQLite も置き換えたあとの行しか見ないので、`events` の `raw` と `attrs`、`parse_errors`、画面と API、これから作る MCP の出力のどこにも元の値は出ない。API は返す直前にももう一度マスクにかける（マスクを入れる前に作ったデータベースを読んでも漏らさないため）。

| 隠すもの | 例 |
|---|---|
| コマンドの引数 | `pro attach ***`、`--password ***`、`--token=***`、`mysql -p***`、`sshpass -p ***`、`curl -u user:***` |
| 名前から秘密と分かる値 | `password=***`、`"api_key": "***"`、`?access_token=***`、`?key=***` |
| 認証ヘッダーと URL | `Authorization: Bearer ***`、`https://user:***@host/` |
| 形で分かるトークン | GitHub / GitLab / Slack / AWS / Tailscale などのトークン、JWT、秘密鍵のブロック |
| でたらめな長い文字列 | 英数字が 24 文字以上続き、でたらめに見えるもの（16 進数だけなら 32 文字以上） |

迷ったら隠す側に倒しているので、秘密でない値が `***` になることがある。sshd の公開鍵の指紋（`SHA256:…`）と UUID は隠さない。規則を足したら `redact.rs` の試験にも例を足す。

マスクを入れる前に作ったデータベースには元の値が残っている。データベースのファイルを消して取り込み直せば、すべてマスクした状態で作り直される。

## データベース

| 表 | 中身 |
|---|---|
| `events` | 正規化イベント 1 行 1 件。時刻（UTC、ミリ秒）、`kind`、`action`、送信元・宛先、`attrs`（JSON）、生の行（秘密はマスク済み） |
| `rollup_1m` / `rollup_1h` / `rollup_1d` | `(区間, kind, action, src_ip, dst_port, proto)` ごとの件数 |
| `parse_errors` | 読めなかった行と理由 |
| `checkpoints` | ファイルごとの読み終えた位置 |

`kind` と `action`:

| `kind` | `action` |
|---|---|
| `firewall` | `drop`（遮断）、`ban`（ポートスキャンの登録） |
| `sshd` | `login_ok`、`login_fail`、`invalid_user` |
| `sudo` | `sudo`、`sudo_denied` |
| `nginx_access` | `request` |

古い行の削除（保持期間）はまだ無い。

## リーダーを足す

1. `readers/<名前>/` に crate を作り、`hell_mon_core::Parser` を実装する。`programs()` に読むファイルのプログラム名、`fields()` に `attrs` へ入れる項目を書く
2. `readers/<名前>/fixtures/<プログラム名>.log` にサンプルの行を置き、`tests/fixtures.rs` から `check_fixtures` を呼ぶ。`UPDATE_FIXTURES=1 cargo test` で期待値の JSON ができるので、中身を目で確かめてからコミットする
3. `crates/hell-mon/src/lib.rs` の `builtin_parsers()` に足す

ログの行は外から来た文字列（ユーザー名、パス、User-Agent など）を含む。リーダーは行末側から区切りを決めて読み、長い値は切り詰める。画面や MCP で出すときはエスケープし、AI への指示として渡さない。

## 開発

```
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

cd web
npm ci
npm run dev          # 画面の開発用サーバー。API は手元の hell-mon serve (127.0.0.1:8317) を呼ぶ
npm run build        # 型の検査とビルド
```

フィクスチャの行は 2 種類ある。前半は helium-audit の文書にある形式から作った行、後半は実際のログから形ごとに選んで匿名化した行。どちらもアドレスは例示用（203.0.113.0/24、192.0.2.0/24、2001:db8::/32、Tailscale は 100.64.0.0/24）で、MAC アドレス、鍵のフィンガープリント、ホスト名も置き換えてある。実際のログから行を足すときは、同じように置き換えてからコミットする。
