#!/bin/sh
# 送信元の場所と組織を引くためのデータベース (DB-IP の City Lite と ASN Lite) を取ってくる。
#
#     tools/fetch-geoip.sh [City の置き場所]
#
# 置き場所を書かなければ、Mac では ~/Library/Application Support/hell-mon/geoip/dbip-city-lite.mmdb、
# ほかでは ${XDG_DATA_HOME:-~/.local/share}/hell-mon/geoip/dbip-city-lite.mmdb。
# 同じ場所を config.toml の [geoip] database に書く。ASN は同じフォルダに dbip-asn-lite.mmdb の名前で
# 置く。hell-mon はそこを見るので、設定に書かなくてよい。データは月に 1 回新しくなるので、
# ときどき (月の初めに) もう一度実行する。動いている hell-mon serve は、ファイルが
# 入れ替わると 1 分ほどで読み直す (前に無かったファイルを置いたときも)。
#
# DB-IP の Lite は CC BY 4.0 で配られていて、登録もキーも要らない。使う画面には
# 出どころ (IP Geolocation by DB-IP、https://db-ip.com) を書く決まりで、画面の下に出している。
set -eu

if [ "$(uname -s)" = Darwin ]; then
    base="$HOME/Library/Application Support/hell-mon"
else
    base="${XDG_DATA_HOME:-$HOME/.local/share}/hell-mon"
fi
dest="${1:-$base/geoip/dbip-city-lite.mmdb}"
dir=$(dirname "$dest")
mkdir -p "$dir"
tmp=$(mktemp "$dir/.fetch-geoip.XXXXXX")
trap 'rm -f "$tmp" "$tmp.gz"' EXIT

# 今月のものがまだ出ていなければ、先月のものを取る
this=$(date +%Y-%m)
if last=$(date -v-1m +%Y-%m 2>/dev/null); then :; else last=$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m); fi

# fetch 種類 置き場所 大きさの下限
fetch() {
    for month in "$this" "$last"; do
        url="https://download.db-ip.com/free/dbip-$1-lite-$month.mmdb.gz"
        echo "取得: $url" >&2
        # 転送された先でも、暗号化していない経路では取らない
        if curl --proto '=https' -fL --retry 2 -o "$tmp.gz" "$url"; then
            gunzip -c "$tmp.gz" > "$tmp"
            # 途中で切れたファイルを置かないように、大きさを確かめてから入れ替える
            size=$(wc -c < "$tmp")
            if [ "$size" -lt "$3" ]; then
                echo "取ってきたファイルが小さすぎる ($size バイト)" >&2
                exit 1
            fi
            chmod 644 "$tmp"
            mv "$tmp" "$2"
            echo "置いた: $2 ($month)" >&2
            return
        fi
    done
    echo "取れなかった: $1" >&2
    exit 1
}

fetch city "$dest" 10000000
fetch asn "$dir/dbip-asn-lite.mmdb" 1000000
