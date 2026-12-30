# 設定ファイル（config.toml）の説明書

インストールしたあとに設定を変えるときに読むもの。どの項目が何を決めるか、既定の値、書き方の例、変えたあとに何を起動し直すかをまとめた。項目の名前と既定の値は `crates/hell-mon/src/config.rs` から取っている。

- [設定ファイルの場所](#設定ファイルの場所)
- [変えたあとの手順](#変えたあとの手順)（確かめる、起動し直す）
- [項目の一覧](#項目の一覧)
- 各項目: [`database`](#database) / [`[[pipeline]]`](#pipeline) / [`[formats]`](#formats) / [`[sshd]`](#sshd) / [`[server]`](#server) / [`[server.tls]`](#servertls) / [`[receive]`](#receive) / [`[arrival]`](#arrival) / [`[audit]`](#audit) / [`[geoip]`](#geoip) / [`[mcp]`](#mcp) / [`[virustotal]`](#virustotal)
- [設定ファイルの外にあるもの](#設定ファイルの外にあるもの)（トークン、環境変数）
- [よくある変更](#よくある変更)

## 設定ファイルの場所

`ansible/install.yml` で入れたときは次の場所にある。

| | 設定ファイル | データ（データベース、トークン、GeoIP、証明書） |
|---|---|---|
| macOS | `~/Library/Application Support/hell-mon/config.toml` | 設定と同じフォルダ |
| Linux `system`（既定） | `/etc/hell-mon/config.toml` | `/var/lib/hell-mon` |
| Linux `user` | `~/.config/hell-mon/config.toml`（`$XDG_CONFIG_HOME` があればその下） | `~/.local/share/hell-mon` |

`hell-mon` のコマンドは、`--config` を付けなければ次の順に探す。

1. いまのフォルダの `config.toml`
2. 既定の場所（macOS は `~/Library/Application Support/hell-mon/config.toml`、ほかは `$XDG_CONFIG_HOME/hell-mon/config.toml`、無ければ `~/.config/hell-mon/config.toml`）
3. Linux では、2 が無ければ `/etc/hell-mon/config.toml`

常駐のプロセス（launchd、systemd）は `--config` で設定ファイルをはっきり渡しているので、いまのフォルダに関係なく上の表のファイルを読む。手でコマンドを打つときは、リポジトリのフォルダなど `config.toml` があるところで打つと、そちらを読んでしまうので気をつける。

### Ansible は、すでにある設定ファイルを書き換えない

`install.yml` は、設定ファイルが無いときだけ作る。もう一度実行しても（更新のときも）、手で書き換えた内容はそのまま残る。例外は次の 3 つで、どれも「その節が無いときに、末尾に足す」だけ。

- `[geoip]` が無ければ、`database = ".../geoip/dbip-city-lite.mmdb"` を足す（`hellmon_geoip=true`、既定）。組織を引く `dbip-asn-lite.mmdb` も同じフォルダに取ってくるが、設定は要らない
- `[server.tls]` が無ければ、`cert` と `key` を足す（`hellmon_tls=true` のときだけ）
- `[receive]` が無ければ、`listen` を足す（`hellmon_reports=true` のときだけ）

足したところは `# BEGIN ansible/install.yml が足した ...` と `# END ...` の行で囲んである。囲みの中は書き換えてよい（`[geoip]`、`[server.tls]`、`[receive]` の見出しが残っていれば、次の実行でも手を付けない）。節を見出しごと消すと、次の実行でまた足される。GeoIP が要らないときは `-e hellmon_geoip=false` で実行する。

そのため、`hellmon_log_root`、`hellmon_pipelines`、`hellmon_listen` などの Ansible の変数は、設定ファイルを新しく作るときにしか効かない。入れたあとは、この説明書を見て `config.toml` を手で直す。

ファイルの権限は、macOS と Linux `user` では `600`（持ち主だけ）、Linux `system` では `640`（持ち主は root、グループは `hell-mon`）。VirusTotal の API キーを書くので、ほかの人が読めるようにしない。Linux `system` で書き換えるときは `sudo` を使う（`sudoedit /etc/hell-mon/config.toml`）。

## 変えたあとの手順

### 1. 書いた内容を確かめる

設定ファイルを読めるかは、何も変えないコマンドで確かめられる。誤りがあれば、どの項目がおかしいかを表示して止まる。

```sh
hell-mon parsers > /dev/null && echo OK          # 設定全体を読み、[formats] と format も確かめる
hell-mon tls check                               # [server.tls] の証明書と秘密鍵を読めるか（HTTPS のとき）
```

Linux `system` では `sudo -u hell-mon hell-mon parsers > /dev/null` のように、`hell-mon` のユーザーで打つ。

知らない項目（書き間違い）があると、`unknown field` と出て起動しない。項目の名前は下の一覧と同じ綴りで書く。

### 2. 起動し直す

設定ファイルは、プロセスが起動するときに 1 回だけ読む。変えたら、その項目を使うプロセスを起動し直す（どのプロセスが使うかは[項目の一覧](#項目の一覧)の「効く先」）。

いちばん簡単なのは playbook で両方を起動し直すこと（`ansible` フォルダで）:

```sh
ansible-playbook install.yml -e hellmon_restart=true -e hellmon_build=false
# 自分の inventory を使っているなら -i を付ける（例: -i inventories/local）
```

1 つだけ起動し直すなら、直接こうする。

| | `serve` を起動し直す | `ingest` を起動し直す |
|---|---|---|
| macOS（LaunchAgent、既定） | `launchctl kickstart -k gui/$(id -u)/com.github.miru.hell-mon.serve` | `launchctl kickstart -k gui/$(id -u)/com.github.miru.hell-mon.ingest` |
| macOS（`system`） | `sudo launchctl kickstart -k system/com.github.miru.hell-mon.serve` | `sudo launchctl kickstart -k system/com.github.miru.hell-mon.ingest` |
| Linux `system` | `sudo systemctl restart hell-mon-serve` | `sudo systemctl restart hell-mon-ingest` |
| Linux `user` | `systemctl --user restart hell-mon-serve` | `systemctl --user restart hell-mon-ingest` |

`hell-mon mcp`（標準入出力の MCP サーバー）は AI のクライアントが起動するので、Claude Code や Claude Desktop を起動し直すと新しい設定で動く。

起動し直したあと、設定に誤りがあるとプロセスはすぐ終わり、launchd や systemd が 10 秒おきに起動し直し続ける。そうなっていないかは、ログで確かめる。

| | ログ |
|---|---|
| macOS | `~/Library/Logs/hell-mon/serve.log`、`ingest.log` |
| Linux | `journalctl -u hell-mon-serve -e`（`user` なら `journalctl --user -u hell-mon-serve -e`） |

### 起動し直さなくてよいもの

- 証明書と秘密鍵のファイルの中身（`[server.tls]` の `cert`、`key` が指すファイル）。`serve` は 30 秒おきに見て、新しくなっていれば読み直す
- GeoIP のデータベースのファイルの中身（`[geoip]` の `database` と `asn_database` が指すファイル）。`serve` と `mcp` は 60 秒おきに見て、新しくなっていれば読み直す

どちらも「ファイルの中身が変わったとき」の話で、設定ファイルに書いたパスを変えたときは起動し直す。

## 項目の一覧

「効く先」は、その項目を読むプロセス。そのプロセスを起動し直すと変更が効く。

| 項目 | 型 | 既定 | 効く先 |
|---|---|---|---|
| [`database`](#database) | パス | （必須） | ingest、serve、mcp |
| [`[[pipeline]]`](#pipeline) `name` | 文字列 | （必須） | ingest |
| `[[pipeline]]` `host` | 文字列 | 無し | ingest |
| `[[pipeline]]` `root` | パス | （必須） | ingest |
| `[[pipeline]]` `format` | 文字列 | 無し | ingest（serve、mcp も存在を確かめる） |
| `[[pipeline]]` `per_host` | 真偽 | `false` | ingest |
| `[sshd]` `trusted_networks` | CIDR の配列 | プライベートアドレスと CGNAT など | ingest |
| [`[formats]`](#formats) `dir` | パス | 無し | ingest、serve、mcp |
| [`[server]`](#server) `listen` | 文字列か配列 | `"127.0.0.1:8317"` | serve |
| `[server]` `allowed_hosts` | 文字列の配列 | `[]` | serve |
| `[server]` `token_file` | パス | データベースと同じフォルダの `tokens` | 前の版のトークンを取り込むときだけ |
| [`[server.tls]`](#servertls) `cert` | パス | （節を書くなら必須） | serve、receive |
| `[server.tls]` `key` | パス | （節を書くなら必須） | serve、receive |
| [`[receive]`](#receive) `listen` | 文字列か配列 | `"127.0.0.1:8318"` | receive |
| `[receive]` `retention_days` | 整数 | `90` | receive |
| [`[arrival]`](#arrival) `max_silent_minutes` | 整数 | `30` | serve、mcp |
| `[arrival]` `ignore_hosts` | 文字列の配列 | `[]` | serve、mcp |
| [`[audit]`](#audit) `last_run` | パス | （節を書くなら必須） | serve、mcp |
| `[audit]` `max_age_hours` | 整数 | `36` | serve、mcp |
| `[audit]` `out` | パス | 無し（監査の結果は出ない） | serve、mcp |
| [`[geoip]`](#geoip) `database` | パス | 無し（地図と国は出ない） | serve、mcp |
| `[geoip]` `asn_database` | パス | `database` と同じフォルダの `dbip-asn-lite.mmdb` | serve、mcp |
| `[geoip]` `home` | `{ lat, lon, label }` | 無し（宛先アドレスから引く） | serve |
| `[geoip.homes]` `<ホスト名>` | `{ lat, lon, label }` | 無し（`home`、それも無ければ宛先アドレスから引く） | serve |
| [`[blocks]`](#blocks) `webscan_hours` | 整数 | `24` | serve、mcp |
| `[blocks]` `portscan_hours` | 整数 | `24` | serve、mcp |
| [`[manual_block]`](#manual_block) `key` | パス | （節を書くなら必須） | serve |
| `[manual_block]` `known_hosts` | パス | （節を書くなら必須） | serve |
| `[manual_block.hosts.<ホスト名>]` `address` | 文字列 | （1 つは必須） | serve |
| `[manual_block.hosts.<ホスト名>]` `port` | 整数 | `22` | serve |
| `[manual_block.hosts.<ホスト名>]` `user` | 文字列 | `"hell-block"` | serve |
| [`[mcp]`](#mcp) `max_output_chars` | 整数 | `50000` | serve（`/mcp`）、mcp |
| [`[virustotal]`](#virustotal) `api_key` | 文字列 | 無し（引かない） | serve、mcp |
| `[virustotal]` `cache_days` | 整数 | `7` | serve、mcp |
| `[virustotal]` `requests_per_minute` | 整数 | `4` | serve、mcp |
| `[virustotal]` `requests_per_day` | 整数 | `500` | serve、mcp |
| `[virustotal]` `auto_top` | 整数 | `50` | serve |

パスはどれも、先頭の `~/` をホームのフォルダに置き換える。常駐のプロセスは別のフォルダで動くので、相対パスは使わず、`/` か `~/` で始める。

TOML の書き方の注意: `[server]` などの節の見出しのあとに書いた行は、次の見出しまでその節に入る。`database` のような節に入らない項目は、ファイルの先頭（最初の見出しより前）に書く。

---

## `database`

イベントや集計を入れる SQLite のファイル。無ければ作る。

```toml
database = "~/Library/Application Support/hell-mon/hell-mon.db"
```

- 必須。`[[pipeline]]` などの節より前に書く
- 同じフォルダに `-wal`、`-shm` のファイルもできる。自己署名の証明書（`tls/`）も、ほかに書かなければこのフォルダに置かれる。ユーザーとトークンはデータベースの中にある
- 別のファイルにすると、取り込みは最初からやり直しになる（どこまで読んだかの控えもデータベースの中にあるため）。前のデータベースを移すなら、`ingest` と `serve` を止めてからファイルを動かし、パスを書き換えて起動する

## `[[pipeline]]`

読むログのフォルダ 1 つと、その読み方。読むフォルダの数だけ書く。1 つは要る。

```toml
[[pipeline]]
name = "web1"
host = "web1"
root = "/var/log/hell-mon-sources/web1"

[[pipeline]]
name = "fortigate"
host = "fgt-edge"
root = "/var/log/fortigate"
format = "fortigate"

# ホストごとに分けたフォルダ (hell-mon の受け口が書く形) を、1 つでまとめて読む
[[pipeline]]
name = "sources"
root = "/var/log/hell-mon-sources"
per_host = true
```

| 項目 | 意味 |
|---|---|
| `name` | このパイプラインの名前。イベントの `source` に入り、画面や API の絞り込みに使う。空にせず、パイプラインどうしで重ねない |
| `host` | ログを出したホストの名前。rsyslog が書いた行にはホスト名が無いので、ここで与える。行の中にホスト名の項目があるもの（FortiGate の `devname` など）は、そちらを使う |
| `root` | `<root>/YYYY/MM/DD/<プログラム名>.log` の `<root>`。hell-mon はこのフォルダを読むだけで、何も書かない |
| `per_host` | `true` にすると、`root` を `<root>/<ホスト名>/YYYY/MM/DD/<プログラム名>.log` のようにホストごとに分けた置き場として読み、ホスト名はフォルダの名前から取る（`host` は書かない）。hell-mon の受け口（`hellmon_receiver`）が書く形で、サーバーを足しても設定を書き足さなくてよい。名前が `.` で始まるフォルダと数字だけのフォルダは読まない |
| `format` | このフォルダのログの形式（パーサーの id）。書くと、ファイル名に関わらずすべての `*.log` をこの形式で読む。書かなければ、ファイル名（プログラム名）に合うパーサーが読み、合うものが無いファイルは読まない。使える id は `hell-mon parsers` で一覧できる |

変えるときの注意:

- 1 つのパイプラインで読んだイベントの `source` は同じ（パイプラインの名前）。サーバーを見分けるのは `host` で、画面のホストの切り替え、REST API の `host=`、MCP の `host:<名前>` に使う
- `name` はあとから変えない。どこまで読んだかの控えは「パイプラインの名前 + `YYYY/MM/DD/<プログラム名>.log`」で覚えているので、名前を変えるとすべてのファイルを頭から読み直し、同じイベントが二重に入る。前の名前で入ったイベントも、前の名前のまま残る
- `root` は変えてもよい。控えは `root` からの相対パスで覚えているので、ログを別のディスクに移して `root` を書き換えても、続きから読む
- `host` と `format` を変えると、そのあとに読む行から新しい値で入る。すでに入ったイベントは変わらない
- パイプラインを足すと、新しいパイプラインはそのフォルダのいちばん古いファイルから読む。ログが多いと、追いつくまでしばらくかかる
- 存在しない `format` を書くと、`ingest` も `serve` も起動しない

## `[formats]`

自分で書いたログの形式の定義（`*.toml`）を置くフォルダ。書き方は [formats/README.md](../formats/README.md)。

```toml
[formats]
dir = "~/Library/Application Support/hell-mon/formats"
```

- 書かなければ、組み込みの定義（`fortigate`、`arista-eos`）だけを使う
- 組み込みと同じ id の定義を置くと、自分のものを使う
- フォルダが無いか、定義に誤りがあると、`ingest`、`serve`、`mcp` は起動しない。置く前に `hell-mon formats check <定義.toml> <サンプルのログ>` で確かめる
- 定義を足したり直したりしたら、`ingest` と `serve` を起動し直す

## `[sshd]`

SSH のログインを読むときの決まり。

```toml
[sshd]
trusted_networks = ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]   # Tailscale だけを信頼する
```

- `trusted_networks` の外のアドレスからログインできたとき（`Accepted …`）は、重要度を `alert` にする。中からなら `info`。失敗したログインは、どこからでも `notice`
- 書かなければ、ループバック、プライベートアドレス（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、IPv6 の `fc00::/7`）、リンクローカル、CGNAT の範囲（`100.64.0.0/10`。Tailscale もここ）を信頼する
- SSH をインターネットに開けていて、外からのログインが普通なら `["0.0.0.0/0", "::/0"]` と書く（どのログインも `info` になる）
- イベントには `trusted`（信頼するネットワークからか）と `tailnet`（Tailscale のアドレスか）が付く
- 変えたら `ingest` を起動し直す。すでに入ったイベントは変わらない

## `[server]`

画面、REST API、MCP（`/mcp`）を配る `hell-mon serve` の設定。節ごと書かなければ、`127.0.0.1:8317` で待ち受ける。

```toml
[server]
listen = ["127.0.0.1:8317", "https://100.64.0.1:8317"]
allowed_hosts = ["mac.example.ts.net"]
# token_file = "~/Library/Application Support/hell-mon/tokens"
```

### `listen`

待ち受けるアドレスとポート。1 つなら文字列、いくつもあるなら配列で書く。

| 書き方 | 意味 |
|---|---|
| `"127.0.0.1:8317"` | このマシンの中からだけ届く（既定） |
| `"100.64.0.1:8317"` | そのアドレス（Tailscale のアドレスなど）で、平文の HTTP |
| `"http://100.64.0.1:8317"` | 上と同じ |
| `"https://100.64.0.1:8317"` | そのアドレスで HTTPS。`[server.tls]` が要る |
| `"0.0.0.0:8317"` / `"[::]:8317"` | このマシンのすべての IPv4 / IPv6 アドレス |

- アドレスとポートの両方を書く。名前（`mac.local:8317`）は書けない。名前で開くときは `allowed_hosts` に書く
- 127.0.0.1（と `::1`）以外のアドレスを書いたら、トークンが 1 つは要る（[トークン](#トークン)）。トークンが無いと `serve` は起動しない
- 平文の HTTP を外に向けるのは、Tailscale のような閉じた経路だけにする。ほかの経路なら `https://` にする
- 書いたアドレスのどれか 1 つでも待ち受けられないと、`serve` は起動しない（launchd や systemd が 10 秒おきに起動し直すので、Tailscale のアドレスがあとから付いたときは、そこで動き出す）
- 手で動かすときは `hell-mon serve --listen 127.0.0.1:9000` のように渡すと、設定の `listen` の代わりに使う（何度も書ける）
- Linux `system` では、1024 より小さいポート（443 など）では待ち受けられない

### `allowed_hosts`

アドレスでなく名前（`https://mac.example.ts.net:8317` など）で開くとき、その名前。ここに無い名前で開くと `403` と「この名前では開けない」が返る（DNS リバインディングを防ぐため）。

- アドレスそのもの（`100.64.0.1`）と `localhost` は書かなくても通る
- 大文字と小文字は区別しない。ポートは書かない
- `hell-mon tls generate` で自己署名の証明書を作ると、ここに書いた名前も証明書に入る。名前を足したら証明書も作り直す（`hell-mon tls generate --force`）

### `token_file`

前の版がトークン（のハッシュ）を置いていたファイル。書かなければ、`database` と同じフォルダの `tokens`。いまのトークンはデータベースに入っていて、このファイルは、あれば最初に一度だけ取り込んで `tokens.imported` に名前を変える（README の「前の版のトークンから移るとき」）。ふつうは書かない。

## `[server.tls]`

HTTPS の証明書と秘密鍵（PEM）。`listen` に `https://` のアドレスがあるときに要る。

```toml
[server.tls]
cert = "~/Library/Application Support/hell-mon/tls/cert.pem"
key = "~/Library/Application Support/hell-mon/tls/key.pem"
```

| 項目 | 意味 |
|---|---|
| `cert` | 証明書。中間の証明書があれば、続けて同じファイルに入れる |
| `key` | 秘密鍵。持ち主だけが読めるようにする（`chmod 600`）。グループやほかの人にも読めると `serve` は起動しない |

- 自己署名のものは `hell-mon tls generate` で作れる（置く先はこの節の `cert` と `key`、節が無ければ `database` と同じフォルダの `tls/cert.pem` と `tls/key.pem`）。`tailscale cert` や certbot で取ったものを使うなら、そのファイルを指す
- ファイルの中身が新しくなると、`serve` は 30 秒以内に読み直す。証明書の更新のために起動し直さなくてよい。読み直せないとき（鍵と証明書が対になっていないなど）は、前の証明書のまま動き続け、ログにエラーを出す
- いまの証明書のフィンガープリントは `hell-mon tls check` で見られる
- 秘密鍵をリポジトリに入れたり、ほかの人に送ったりしない

## `[receive]`

監査されるサーバーの報告を受け取る `hell-mon receive` の設定。この節を書いたときだけ `hell-mon receive` が使える。ログを受ける rsyslog の受け口（`hellmon_receiver`）とは別のもの。

```toml
[receive]
listen = ["https://100.64.0.1:8318"]
retention_days = 90
```

| 項目 | 意味 |
|---|---|
| `listen` | 待ち受けるアドレスとポート。書き方は [`[server]` の `listen`](#listen) と同じ。このマシンの外から届くアドレスは `https://` だけで、平文を書くと設定の誤りになる。証明書は `[server.tls]` のものを使う |
| `retention_days` | 報告を残す日数（受け取った時刻から）。パッケージだけの報告は最新の 1 件だけを残し、新しいものが届かないままこの日数を過ぎれば消す。1〜3650。過ぎたものは 1 時間おきに消す |

- 報告は、`database` と同じフォルダの `receive/receive.db` に入る。ログのデータベースとは別のファイル
- 変えたら `receive` を起動し直す（macOS は `com.github.miru.hell-mon.receive`、Linux は `hell-mon-receive`）。サーバーの登録とトークンの変更はすぐ効く
- 使い方と上限は README の「監査の報告を受け取る」

## `[arrival]`

ログが届かなくなっていないかを見る。書かなくても、下の既定の値で見る。

```toml
[arrival]
max_silent_minutes = 30
ignore_hosts = ["old1"]
```

| 項目 | 意味 |
|---|---|
| `max_silent_minutes` | あるホストのいちばん新しいイベントがこの分数より古ければ、届いていないとみなす。0〜43200（30 日）。0 なら見張らない |
| `ignore_hosts` | 見なくてよいホスト。やめたサーバーや、めったにログを出さない機器の名前（`/api/v1/hosts` の `host`）を書く |

- 届いていないホストがあるときと、まだ 1 件も届いていないときに、画面の上（どのページでも）、`/api/v1/arrival`、MCP の `list_sources` で知らせる。届き始めれば消える
- 見るのは、hell-mon が読めたイベントの時刻。送る側、受け口、`hell-mon ingest` のどれが止まっても分かるが、どれが止まったかは分からない
- インターネットに直接つながるサーバーなら、ふつうは数分おきにイベントがある。外から届かないサーバーのようにログの少ないホストでは、止まっていなくても知らせることがある。そのときは `max_silent_minutes` を延ばすか、`ignore_hosts` に足す
- サーバーの時計が上限より遅れていても、届いていないと見える
- 変えたら `serve` を起動し直す
- 0.3.0 までの版はこの節を知らず、書いてあると起動しない。古い版に戻すときは、この節も消す

## `[audit]`

監査ツール（[hell-audit](https://github.com/miru/hell-audit)）の毎日の流れが止まっていないかを見る。`out` も書けば、監査の結果と AI の見立てを、管理者と `readers` のユーザーに見せる。節を書かなければ、どちらもしない。

```toml
[audit]
last_run = "~/hell-audit/last-run.json"
max_age_hours = 36
out = "~/hell-audit/out"
readers = ["guest"]
```

| 項目 | 意味 |
|---|---|
| `last_run` | 毎日の流れが最後まで動くたびに書くファイル（`HELL_AUDIT_HOME` の `last-run.json`）。読むのは中の時刻だけ |
| `max_age_hours` | 最後に終わってからこの時間を過ぎたら、止まったとみなす。1〜8760。流れが 1 日 1 回なら 36 のままでよい |
| `out` | 毎日の流れが、日ごとの結果を書くフォルダ（`HELL_AUDIT_HOME` の `out`）。書くと、監査の結果と AI の見立てを、画面の「監査」、REST API（`/api/v1/audit/findings`、`/api/v1/audit/report`）、MCP（`get_audit_findings`、`get_audit_report`）で読める。省くと見せない |
| `readers` | 管理者のほかに、監査の結果と AI の見立てを読めるユーザーの名前。省くと管理者だけ。`out` と一緒に書く |

- 止まったとき、ファイルが無いとき、読めないときに、画面の上（どのページでも）、`/api/v1/audit`、MCP の `list_sources` で知らせる。確かめられないことを「動いている」とは見せない
- `out` の中の、名前が日付（`2026-12-02`）のフォルダにある `summary.json` と `report-ai.md` だけを読む。シンボリックリンクはたどらず、16 MiB（`report-ai.md` は 4 MiB）より大きいファイルは読まない。使い方は README の「毎日の監査の結果」
- `serve` を動かすユーザーがファイルを読めること。hell-audit は結果を、書いたユーザーだけが読める権限で作る。Linux でサービスとして入れたときは `hell-mon` のユーザーで動くので、毎日の流れも同じユーザーで動かすか、フォルダとファイルを読めるようにする
- 変えたら `serve` を起動し直す
- `readers` に書くのはユーザー名（`hell-mon user list` に出るもの）。一覧と見立ての両方に同じように効き、片方だけを見せることはできない（レポートに、同じ問題の一覧が入っているため）。管理者は書かなくても読め、外すこともできない。いないユーザーの名前があると、起動のときに記録（ログ）で知らせる
- 名前で見るので、ユーザーを消して同じ名前で作り直すと、その人も読める。消すときは `readers` からも消す
- 0.3.0 までの版は `out` と `readers` を知らず、書いてあると起動しない。古い版に戻すときは、この行も消す

## `[geoip]`

送信元アドレスから国と都市、アドレスを配っている組織を引くデータベース。地図、国別と組織別の集計、アドレスの横の国に使う。

```toml
[geoip]
database = "~/Library/Application Support/hell-mon/geoip/dbip-city-lite.mmdb"
home = { lat = 35.68, lon = 139.76, label = "web1" }

# ホストごとの場所。ここに無いホストは home に集まる
[geoip.homes]
web1 = { lat = 50.11, lon = 8.68, label = "Frankfurt" }
```

| 項目 | 意味 |
|---|---|
| `database` | MaxMind DB 形式（`.mmdb`）の City のデータベース。DB-IP City Lite（`tools/fetch-geoip.sh` が取ってくるもの）か GeoLite2 City。書かなければ地図と国は出ないが、ほかは動く |
| `asn_database` | MaxMind DB 形式の ASN のデータベース（組織の名前と AS 番号）。DB-IP ASN Lite か GeoLite2 ASN。書かなければ、`database` と同じフォルダの `dbip-asn-lite.mmdb`（`tools/fetch-geoip.sh` が置く名前）を読む。ファイルが無ければ、起動のときに警告が 1 行出て、組織が出ないだけで動く。この項目を知らない版（0.3.0 まで）は、書いてあると起動しない |
| `home` | 地図で線が集まる先（サーバーのある場所）。`lat` は緯度（北が正、-90〜90）、`lon` は経度（東が正、-180〜180）、`label` は地図に出す名前（省いてよい）。`homes` に書いていないホストはここに集まる。どちらにも書かなければ、そのホストのファイアウォールのログでいちばん多い宛先アドレスの場所を使う |
| `homes` | ホストごとの場所。`[geoip.homes]` の下に `<ホスト名> = { lat, lon, label }` を並べる。ホストが複数あると、地図は送信元からそれぞれのホストの場所へ線を引き、サーバーの印にホスト名を出す |

- `install.yml` が `database` の行を足し、月に 1 回（3 日の 4:20）2 つのファイルを新しくする。ファイルが新しくなると、`serve` と `mcp` は 60 秒以内に読み直す
- 国と組織はイベントに保存しているのではなく、集計のときに引いている。データベースを新しくすると、過去のイベントの国と組織も新しいデータで出る
- サーバーの場所が宛先アドレスからうまく引けない（プライベートなアドレス、NAT の内側など）ときは `home` を書く

## `[blocks]`

自動遮断の長さ。「遮断」の画面、REST API の `/blocks`、MCP の `search_blocks` が、解除の予定を計算するのに使う。

```toml
[blocks]
webscan_hours = 24
portscan_hours = 24
```

| 項目 | 意味 |
|---|---|
| `webscan_hours` | Web の探査の自動遮断（webscan）の長さ（時間）。1〜720 |
| `portscan_hours` | ポートの走査の自動遮断（portscan）の長さ（時間）。1〜720 |

- hell-audit の role `hell_defense_webscan` と `hell_defense_portscan` は、遮断ごとの長さをログに書くので、その長さを使う。ここの値を使うのは、長さが書かれていないときだけ
- helium-audit の遮断の長さはログに書かれないので、サーバーの側で変えたときは、ここにも同じ値を書く（サーバーの設定が秒なら、時間に直す）
- ここを変えても、サーバーの遮断の長さは変わらない。過去の遮断の解除予定も、新しい長さで計算し直して出す

## `[manual_block]`

画面から手動で遮断し、解除するための SSH の設定。書かなければ、ボタンは出ず、サーバーにつなぐこともない。何ができるかは README の「[手動で遮断し、解除する](../README.md#手動で遮断し解除する)」にある。

```toml
[manual_block]
key = "~/.config/hell-mon/manual-block"
known_hosts = "~/.config/hell-mon/manual-block.known_hosts"

[manual_block.hosts.web1]     # ログのホスト名
address = "100.64.0.10"
```

| 項目 | 意味 |
|---|---|
| `key` | 命じるためだけに作った秘密鍵。`serve` が動くユーザーだけが読めるようにする（`chmod 600`）。人が押したときに自動で使うので、パスフレーズは付けない |
| `known_hosts` | サーバーのホスト鍵を書いたファイル。ここに無い鍵のサーバーにはつながない。初めてのつなぎ先を自動で信じることもしない |
| `hosts` | 命じられるサーバー。`[manual_block.hosts.<ホスト名>]` の `<ホスト名>` は、ログのホスト名（画面の上の帯や `/hosts` に出る名前）と同じにする。違う名前にすると、遮断の行に解除のボタンが出ず、前から使えていた相手かどうかも調べられない |
| `address`、`port` | つなぐ先。閉じた経路（Tailscale など）のアドレスを勧める |
| `user` | サーバーの側の利用者。hell-audit の role `hell_defense_manual` が作る名前のまま（`hell-block`）でよい |

用意の順:

1. hell-mon のマシンで、`serve` が動くユーザーのまま鍵を作る。

   ```sh
   mkdir -p -m 700 ~/.config/hell-mon
   ssh-keygen -t ed25519 -N '' -C hell-mon-manual-block -f ~/.config/hell-mon/manual-block
   ```

2. 公開鍵（`manual-block.pub`）を、hell-audit の `helldef_manual_key` に書き、hell-mon のマシンのアドレスを `helldef_manual_from` に書いて、サーバーに role を入れる（hell-audit の[防御の手引き](https://github.com/miru/hell-audit/blob/main/docs/guide/defense_ja.md)）。
3. サーバーのホスト鍵を `known_hosts` に書く。`ssh-keyscan` の答えはそのまま信じず、サーバーの上で見た指紋と同じことを確かめる。

   ```sh
   ssh-keyscan -t ed25519 100.64.0.10 > ~/.config/hell-mon/manual-block.known_hosts
   ssh-keygen -lf ~/.config/hell-mon/manual-block.known_hosts   # 手元の指紋
   # サーバーの上で: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
   ```

4. 設定に上の節を書き、`serve` を起動し直す。管理者で画面に入り直すと、「遮断」に「手動で遮断する」が出る。

- ふだんの SSH の設定（`~/.ssh/config`）、`known_hosts`、ssh-agent は使わない。使うのは `/usr/bin/ssh` と、ここに書いた鍵だけ
- 「サーバーにつながらなかった」と出たときの理由（鍵が違う、ホスト鍵が違う、鍵のファイルをほかの人も読める、など）は、`serve` のログに出る
- パスに引用符、`\`、`%`、`$` は使えない
- 使うのをやめるときは、この節を消して `serve` を起動し直し、鍵を消す。効いている手動の遮断は、サーバーの側で期限まで残る

## `[mcp]`

MCP サーバー（`hell-mon mcp` と、`serve` の `/mcp`）の設定。

```toml
[mcp]
max_output_chars = 50000
```

| 項目 | 意味 |
|---|---|
| `max_output_chars` | 1 つのツールの結果の長さの上限（文字数）。10,000〜1,000,000。大きくすると 1 回に読めるイベントが増えるが、AI の文脈を多く使う |

- 既定の 50,000 は、Claude Code が既定で受け取れる長さ（25,000 トークン）に収まる値。これより大きくするなら、クライアントの上限も上げる（Claude Code は環境変数 `MAX_MCP_OUTPUT_TOKENS`）
- `serve` の `/mcp` を使っているなら `serve` を、`hell-mon mcp` を使っているなら AI のクライアントを起動し直す

## `[virustotal]`

送信元アドレスの評判を VirusTotal で引き、画面のアドレスの横に赤・黄・緑で出す（MCP の答えにも入る）。`api_key` が無ければ引かず、VirusTotal のページへのリンクだけを出す。

```toml
[virustotal]
api_key = "（VirusTotal の API キー）"
cache_days = 7
requests_per_minute = 4
requests_per_day = 500
auto_top = 50
```

| 項目 | 意味 | 範囲 |
|---|---|---|
| `api_key` | VirusTotal の API キー。画面にもログにも出さない | |
| `cache_days` | 引いた結果を覚えておく日数。過ぎたら引き直す | 1〜90 |
| `requests_per_minute` | 1 分に問い合わせる回数の上限。無料のキーは 4 | 1 以上 |
| `requests_per_day` | 24 時間に問い合わせる回数の上限。無料のキーは 500 | 1 以上 |
| `auto_top` | この 24 時間で件数の多い送信元を、いくつまで自動で引くか。0 なら自動では引かない（画面で見たアドレスだけを引く） | 0〜200 |

- キーは環境変数 `HELL_MON_VIRUSTOTAL_API_KEY` でも渡せる。両方あれば環境変数を使う。ただし launchd の plist と systemd の unit は `install.yml` が書き直すので、常駐のプロセスに渡すなら設定ファイルに書くのが簡単（Linux なら `systemctl edit hell-mon-serve` で `Environment=` を足す方法もあり、これは書き直されない）
- キーを書いたら、設定ファイルをほかの人が読めないようにしておく（`install.yml` が作ったファイルは最初からそうなっている）。設定ファイルをリポジトリに入れたり、人に見せたりするときはキーの行を消す
- 有料のキーなら、`requests_per_minute` と `requests_per_day` を契約の上限に合わせて上げる。上限より大きくすると VirusTotal に断られる
- 引いた結果は `database` に覚える（`serve` と `mcp` が書く）

## 設定ファイルの外にあるもの

### ユーザーとトークン

画面のログイン（ユーザー名とパスワード）と、API と MCP のトークンに使う。設定ファイルではなく `database` の SQLite に入っていて（パスワードとトークンはハッシュだけ）、画面の「アカウント」かコマンドで扱う。くわしくは README の「認証」。

```sh
hell-mon user add <名前>                 # ユーザーを作る。最初のユーザーは管理者になる
hell-mon user list                       # 一覧
hell-mon user passwd <名前>              # パスワードを決め直す
hell-mon token add <名前> --user <ユーザー>   # トークンを作る。このときに 1 回だけ表示される
hell-mon token list                      # 一覧
hell-mon token remove <名前> --user <ユーザー>
```

Linux `system` では `sudo -u hell-mon hell-mon user add <名前>` のように打つ。コマンドで変えたことは、動いている `serve` にもすぐに効く（起動し直さなくてよい）。

### 環境変数

| 変数 | 意味 |
|---|---|
| `HELL_MON_VIRUSTOTAL_API_KEY` | `[virustotal] api_key` の代わり。設定ファイルより優先する |
| `XDG_CONFIG_HOME` | Linux で、設定ファイルを探す場所（[設定ファイルの場所](#設定ファイルの場所)） |

### Ansible が持っているもの

launchd の plist（`~/Library/LaunchAgents/com.github.miru.hell-mon.*.plist`）と systemd の unit（`hell-mon-*.service`、`hell-mon-geoip.timer`）は `install.yml` が作ったもので、手で書き換えても次の実行で元に戻る。起動のしかたを変えたいときは、[ansible/roles/hellmon/defaults/main.yml](../ansible/roles/hellmon/defaults/main.yml) の変数を inventory に書いて実行し直す。

## よくある変更

### ほかの端末から開けるようにする

```sh
hell-mon user add miru                      # 1. ログインするユーザーを作る (まだいなければ)
```

```toml
[server]                                     # 2. config.toml
listen = ["127.0.0.1:8317", "100.64.0.1:8317"]   # Tailscale のアドレスを足す
```

3. `serve` を起動し直す。名前（`mac.example.ts.net`）で開くなら `allowed_hosts` にも足す。

### HTTPS にする

```sh
hell-mon tls generate --name mac.example.ts.net   # 自己署名の証明書と鍵を作る（表示される [server.tls] を設定に足す）
```

```toml
[server]
listen = ["127.0.0.1:8317", "https://100.64.0.1:8317"]

[server.tls]
cert = "~/Library/Application Support/hell-mon/tls/cert.pem"
key = "~/Library/Application Support/hell-mon/tls/key.pem"
```

`hell-mon tls check` で確かめてから `serve` を起動し直す。

### 読むログのフォルダを足す

`[[pipeline]]` を 1 つ足し、`hell-mon parsers > /dev/null` で確かめてから `ingest` を起動し直す（`format` を使ったなら `serve` も）。

### サーバーを足す

受け口（`/var/log/hell-mon-sources` など）を `per_host = true` のパイプラインで読んでいれば、設定は変えなくてよい。新しいサーバーのフォルダができると、次の取り込みから読む。サーバーごとにパイプラインを書いているなら、`[[pipeline]]` を 1 つ足す。地図の場所を決めたいときは `[geoip.homes]` に足して `serve` を起動し直す。

### VirusTotal を使い始める

`[virustotal]` に `api_key` を書き、`serve` を起動し直す（`hell-mon mcp` を使っているなら AI のクライアントも）。

### MCP で 1 回に読める量を増やす

`[mcp] max_output_chars` を上げ、Claude Code の `MAX_MCP_OUTPUT_TOKENS` も合わせて上げる。`serve`（`/mcp` のとき）か AI のクライアントを起動し直す。
