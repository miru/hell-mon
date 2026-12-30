#!/usr/bin/env bash
# 報告の受け口を Ansible でこのマシンに入れ、HTTPS で報告を送り、書き出して、外す。
# systemd の設定を変えるので、使い捨ての Linux だけで動かす (CI が使う)。
set -euo pipefail
[[ "${HELL_MON_DISPOSABLE:-}" == 1 ]] || { echo "使い捨てのマシンで HELL_MON_DISPOSABLE=1 を付けて動かす" >&2; exit 1; }
cd "$(dirname "$0")/../ansible"
work="$(mktemp -d)"
mkdir "$work/logs"
trap '[[ $? == 0 ]] || sudo journalctl -u hell-mon-receive --no-pager | tail -n 30' EXIT

vars=(-e hellmon_geoip=false -e "hellmon_log_root=$work/logs" -e hellmon_tls=true
  -e '{"hellmon_reports": true, "hellmon_reports_listen": ["https://127.0.0.1:8318"]}')
ansible-playbook install.yml "${vars[@]}"
ansible-playbook install.yml "${vars[@]}" -e hellmon_build=false | tee "$work/again"
grep -Eq 'changed=0 .*failed=0' "$work/again"

as() { sudo -u hell-mon hell-mon receive "$@"; }
send() { # <トークン> <本文のファイル> [送り先]。状態の番号を出す
  printf 'header = "Authorization: Bearer %s"\n' "$1" |
    curl -sS -K - --cacert "$work/cert.pem" -H 'Content-Type: application/json' \
      --data-binary @"$2" -o /dev/null -w '%{http_code}' "https://127.0.0.1:8318/ingest/v1/${3:-inventory}"
}
expect() { [[ "$2" == "$1" ]] || { echo "$3: $1 のはずが $2" >&2; exit 1; }; }

sudo cat /var/lib/hell-mon/tls/cert.pem >"$work/cert.pem"
token="$(as add web1)"
as add web2 >/dev/null
printf '{"schema":1,"agent_version":"0.1.0","generated_at":"%s","modules":{}}' "$(date -u +%FT%TZ)" >"$work/report.json"
expect 201 "$(send "$token" "$work/report.json")" 新しい報告
expect 200 "$(send "$token" "$work/report.json")" 同じ報告
expect 401 "$(send wrong "$work/report.json")" 違うトークン
expect 422 "$(send "$token" "$work/report.json" packages)" 毎日の報告をパッケージの側に
sed 's/"modules":{}/"partial":true,"modules":{"packages":{}}/' "$work/report.json" >"$work/packages.json"
expect 422 "$(send "$token" "$work/packages.json")" パッケージだけの報告を毎日の側に
expect 201 "$(send "$token" "$work/packages.json" packages)" パッケージだけの報告
as list

out="$(sudo -u hell-mon mktemp -d)"
# 上で毎日の側に断った報告があるので、書き出したうえで 0 以外で終わる
if as export "$out"; then echo "断った報告があるのに成功した" >&2; exit 1; fi
expect 2 "$(sudo find "$out" -mindepth 1 -type d | wc -l)" 書き出したサーバーの数
expect 1 "$(sudo find "$out/web1" -name '*.json' | wc -l)" web1の報告
expect 0 "$(sudo find "$out/web2" -type f | wc -l)" web2の報告
out="$(sudo -u hell-mon mktemp -d)"
as export --packages "$out"
expect 1 "$(sudo find "$out/web1" -name '*.json' | wc -l)" web1のパッケージだけの報告
expect 1 "$(sudo cat "$out"/web1/*.json | grep -c '"partial":true')" 書き出した報告の印

# 受け口のプロセスからは、ログのデータベースが見えない。同じユーザーの serve の /proc を通しても届かない
pid="$(systemctl show -p MainPID --value hell-mon-receive)"
sudo test -f /var/lib/hell-mon/hell-mon.db
sudo test -f "/proc/$pid/root/var/lib/hell-mon/receive/receive.db"
if sudo test -e "/proc/$pid/root/var/lib/hell-mon/hell-mon.db"; then
  echo "受け口からログのデータベースが見える" >&2
  exit 1
fi
other="/proc/$(systemctl show -p MainPID --value hell-mon-serve)/root/var/lib/hell-mon/hell-mon.db"
sudo -u hell-mon test -e "$other"
if sudo nsenter -t "$pid" -m -U -S "$(id -u hell-mon)" -G "$(id -g hell-mon)" test -e "$other"; then
  echo "受け口から serve の /proc を通してログのデータベースに届く" >&2
  exit 1
fi

ansible-playbook uninstall.yml
if systemctl cat hell-mon-receive >/dev/null 2>&1; then
  echo "unit が残っている" >&2
  exit 1
fi
sudo test -f /var/lib/hell-mon/receive/receive.db
