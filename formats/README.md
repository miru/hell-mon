# ログの形式の定義ファイル

Rust を書かずに、新しい形式のログを hell-mon に読ませるための定義。1 つの形式を 1 つの TOML ファイルに書く。

- このフォルダの `*.toml` は組み込みの定義で、バイナリに埋め込まれる（足したら `crates/formats/src/lib.rs` の `BUILTIN` にも足す）
- 自分の定義は、設定ファイルの `[formats] dir` に書いたフォルダに置く。組み込みと同じ `id` のものがあれば、自分の定義を使う
- どの形式があるかは `hell-mon parsers` で見られる

| 定義 | 読むもの | 確かめた範囲 |
|---|---|---|
| `fortigate.toml` | FortiGate (FortiOS) の syslog、既定の key=value 形式 | traffic の項目と action の値は公式の Log Message Reference で確かめた。utm と event は共通の項目だけ読む |
| `arista-eos.toml` | Arista EOS の syslog（`%機能-重要度-名前: 本文`） | 重要度の番号は公式のマニュアルで確かめた。行の形は napalm-logs の資料による。メッセージごとの本文は読み分けない |

もとにした資料の URL は、それぞれの定義ファイルの先頭に書いてある。どちらも実機のログではまだ確かめていない。

## 使い方

機器のログも、helium と同じく `<root>/YYYY/MM/DD/<名前>.log` に、1 行を `時刻 facility.severity 本文` の形で保存する。機器ごとにフォルダを分け、設定ファイルでそのフォルダの形式を決める:

```toml
[[pipeline]]
name = "fortigate"
host = "fgt-edge"                    # 行にホスト名の項目 (devname) があれば、そちらを使う
root = "/Volumes/Data/fortigate-logs"
format = "fortigate"                 # このフォルダの *.log を、ファイル名に関わらずこの形式で読む
```

`format` を書かないパイプラインは今までどおりで、ファイル名（プログラム名）に合うリーダーが読む。定義に `programs = ["myapp"]` と書けば、そのパイプラインの `myapp.log` も定義ファイルの形式で読める。

受ける側の rsyslog は、機器の行をそのまま残す形で書くのが確実（タグの無い機器の行を rsyslog がタグと本文に分けてしまっても、定義は `facility.severity` のあとの全部を読むので困らない）。たとえば:

```
template(name="DeviceLine" type="string"
         string="%timegenerated:::date-rfc3339% %syslogfacility-text%.%syslogseverity-text% %rawmsg-after-pri:::drop-last-lf%\n")
```

この rsyslog の設定は例で、実機ではまだ試していない。

## 定義を試す

```
hell-mon formats check formats/fortigate.toml sample.log
```

サンプルの各行を読んで、できたイベントか、読めなかった理由を表示する（保存はしない）。サンプルは hell-mon が読む形でも、機器が出したままの行でもよい。読めない行があれば、終了コードが 0 でなくなる。

## 書き方

1 行を 3 段で読む。**取り出す**（行を「項目名と値」にする）、**種類を選ぶ**（項目の値で分ける）、**対応づける**（項目をイベントに入れる）。

```toml
id = "myfw"                  # イベントの kind に入る。英小文字、数字、- と _
version = "1"
description = "…"
programs = []                # プログラム名で選ぶなら、その名前。format で決めるなら要らない
input = "body"               # body: facility.severity のあとの全部 (既定)。message: タグのあとの本文だけ
unmatched = "error"          # 形式に合わない行、どの variant にも合わない行。error: 読めなかった行として残す (既定)。skip: 記録しない
secrets = ["passwd"]         # 値を必ず隠す項目。attrs でも生の行でも *** にする

[extract]
method = "kv"                # kv / regex / json

[time]
epoch = "eventtime"          # エポックからの時刻の項目 (秒、ミリ秒、マイクロ秒、ナノ秒を桁数で見分ける)。
                             # 書かないか、行に無ければ、外枠の時刻を使う

[attr.bytes]                 # attrs に入れる項目の宣言。名前だけ挙げた項目は、文字列として入る
from = "sentbyte"            # 取り出した項目の名前。書かなければ attr の名前と同じ
type = "number"              # string (既定) / number / bool / ip / port
description = "送ったバイト数"   # 画面、API、MCP の説明に出る

[[variant]]
name = "traffic"
when = { type = "traffic", subtype = ["forward", "local"] }   # すべて合えば使う。配列は「どれか」
action = { field = "action", map = { deny = "drop" }, default = "allow" }
severity = { field = "level", map = { warning = "warn" }, default = "info" }   # info / notice / warn / alert
host = "devname"
src_ip = "srcip"
src_port = "srcport"
dst_ip = "dstip"
dst_port = "dstport"
proto = "proto"              # 番号 (6、17 など) は tcp、udp などの名前にする
attrs = ["bytes", "service"]

[[variant]]                  # when の無い variant は、残りのすべての行を受ける
action = { field = "action" }
attrs = ["type", "msg"]
```

**取り出す (`[extract]`)**

| `method` | 読み方 |
|---|---|
| `kv` | `key=value key="空白のある値"`。`=` の無い語は読み飛ばす。同じ名前が 2 度あれば最初のもの |
| `regex` | `pattern` の名前つきキャプチャ `(?P<名前>…)` が項目になる。行の途中から合ってもよい |
| `json` | 行の最初の `{` からを JSON として読む。入れ子は `a.b` の名前になる |

**種類を選ぶ (`[[variant]]`)**

上から順に見て、最初に合ったものを使う。合うとは、`when` の項目がすべてその値で、`pattern` があればそれも合うこと。

- `pattern = { field = "message", regex = '…' }` は、項目にもう 1 つ正規表現をかけて、キャプチャを項目に足す。本文が自由な文の形式（Arista など）で、メッセージごとに中身を取り出すのに使う
- `skip = true` の variant に合った行は記録しない

**対応づける**

- `action` と `severity` は `{ value = "決まった値" }` か `{ field = "項目", map = { … }, default = "…" }`。`map` に無い値は `default`、`default` も無ければ行の値そのまま（action は小文字にして、空白などを `_` にする）
- `src_ip` などに書いた項目が行に無いか、アドレスや番号として読めなければ、空のままにする（行は捨てない）

## 気をつけること

- 秘密のマスクは、定義が行を読む前に行全体にかかる（`crates/core/src/redact.rs`）。名前から秘密と分かる項目（`password=…` など）は何も書かなくても隠れる。それで足りない項目を `secrets` に書く
- ログの値は外から来た文字列。定義では項目を選ぶだけにして、値を組み立てて別の意味にしない
- 定義を足したら、`crates/formats/fixtures/<id>/` にサンプルの行を置いて、`UPDATE_FIXTURES=1 cargo test -p hell-mon-formats` でできた期待値を目で確かめる。サンプルは資料の例にならって書き、実在のアドレスや名前は入れない
