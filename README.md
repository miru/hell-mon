# hell-mon

nftables などのログを集計して、Web の画面で見るためのアプリ。ログの読み込みはリーダー（パーサー）に分けてあり、新しい形式はリーダーを足すだけで対応できる。画面、REST API、MCP サーバーはこれから作る。

今あるのは **取り込みの骨格**: Mac に届いた helium のログを読み、正規化して SQLite に保存するところまで。

## 構成

| 場所 | 中身 |
|---|---|
| `crates/core` | 行の外枠のパーサー、正規化イベント `LogEvent`、`Parser` trait、フィクスチャの共通テスト |
| `readers/firewall` | カーネルログの遮断（`[UFW BLOCK]`、`[nft scanblock\|geoblock in\|out]`、`[nft portscan ban\|net]`） |
| `readers/auth` | SSH のログイン（`sshd-session`）と sudo |
| `readers/nginx` | nginx のアクセスログ（combined 形式） |
| `crates/hell-mon` | 本体。設定、ファイルの追従、SQLite への保存、コマンド |

ログは helium-audit の rsyslog が Mac の `/Volumes/Data/helium-logs/YYYY/MM/DD/<プログラム名>.log` に書いている。1 行は `時刻 facility.severity タグ 本文` の形で、外枠を `crates/core` が分け、本文をプログラム名に合うリーダーが読む。hell-mon はこのフォルダを読むだけで、書き換えない。

## 使い方

```
cp config.example.toml config.toml   # database と root を環境に合わせる
cargo run --release -- ingest                # 今ある分を読んで終わる
cargo run --release -- ingest --follow       # 読み終えても終わらず、新しい行を待つ
cargo run --release -- parsers               # リーダーと、それぞれが出す項目の一覧
```

- どこまで読んだかはファイルごとに SQLite に覚えていて、次は続きから読む。イベント、集計、読んだ位置は 1 つのトランザクションで書くので、途中で止めても二重に入らない
- リーダーが無いファイル（`audispd.log` など）は開かない。リーダーを足したあとで読ませれば、過去の分も先頭から取り込まれる
- 読めなかった行は `parse_errors` に残し、取り込みは止めない
- 元のログファイルは読み取り専用で開く。書き込みも、名前の変更も、削除もしない
- helium の rsyslog は同じ行が続くと `message repeated N times: [ … ]` の 1 行にまとめる。この行は中身を読み、同じイベントを N 件として保存する（時刻はまとめの行の時刻になる）

## 秘密のマスク

パスワード、トークン、API キーらしい部分は、行を読んだ直後に `***` に置き換える（`crates/core/src/redact.rs`）。リーダーも SQLite も置き換えたあとの行しか見ないので、`events` の `raw` と `attrs`、`parse_errors`、これから作る API と MCP の出力のどこにも元の値は出ない。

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
```

フィクスチャの行は 2 種類ある。前半は helium-audit の文書にある形式から作った行、後半は実際のログから形ごとに選んで匿名化した行。どちらもアドレスは例示用（203.0.113.0/24、192.0.2.0/24、2001:db8::/32、Tailscale は 100.64.0.0/24）で、MAC アドレス、鍵のフィンガープリント、ホスト名も置き換えてある。実際のログから行を足すときは、同じように置き換えてからコミットする。
