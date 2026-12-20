#!/bin/sh
# 地図のための GeoIP データベース (DB-IP の City Lite) を取ってくる。
#
#     tools/fetch-geoip.sh [置き場所]
#
# 置き場所を書かなければ、Mac では ~/Library/Application Support/hell-mon/geoip/dbip-city-lite.mmdb、
# ほかでは ${XDG_DATA_HOME:-~/.local/share}/hell-mon/geoip/dbip-city-lite.mmdb。
# 同じ場所を config.toml の [geoip] database に書く。データは月に 1 回新しくなるので、
# ときどき (月の初めに) もう一度実行する。動いている hell-mon serve は、ファイルが
# 入れ替わると 1 分ほどで読み直す。
#
# DB-IP City Lite は CC BY 4.0 で配られていて、登録もキーも要らない。使う画面には
# 出どころ (IP Geolocation by DB-IP、https://db-ip.com) を書く決まりで、地図の下に出している。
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

for month in "$this" "$last"; do
    url="https://download.db-ip.com/free/dbip-city-lite-$month.mmdb.gz"
    echo "取得: $url" >&2
    # 転送された先でも、暗号化していない経路では取らない
    if curl --proto '=https' -fL --retry 2 -o "$tmp.gz" "$url"; then
        gunzip -c "$tmp.gz" > "$tmp"
        # 途中で切れたファイルを置かないように、大きさを確かめてから入れ替える
        size=$(wc -c < "$tmp")
        if [ "$size" -lt 10000000 ]; then
            echo "取ってきたファイルが小さすぎる ($size バイト)" >&2
            exit 1
        fi
        chmod 644 "$tmp"
        mv "$tmp" "$dest"
        echo "置いた: $dest ($month)" >&2
        exit 0
    fi
done
echo "取れなかった" >&2
exit 1
