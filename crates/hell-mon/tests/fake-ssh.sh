#!/bin/sh
# 試験で ssh の代わりに動かす。受け取った引数、環境、標準入力を -i の鍵と同じフォルダに残し、
# そこにある reply を答える (sleep があれば答えない)。
dir= prev=
for a in "$@"; do
  [ "$prev" = -i ] && dir=${a%/*}
  prev=$a
done
for a in "$@"; do printf '%s\n' "$a"; done >"$dir/args"
env >"$dir/env"
cat >>"$dir/requests"
[ -e "$dir/sleep" ] && exec sleep 30
cat "$dir/reply"
exit "$(cat "$dir/exit" 2>/dev/null || echo 0)"
