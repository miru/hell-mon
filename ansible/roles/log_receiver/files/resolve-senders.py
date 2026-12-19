#!/usr/bin/env python3
"""送り元のアドレスとホスト名の組を決める (roles/log_receiver が、何かを変える前に受け口のマシンで実行する)。

受け口は、ログを保存するフォルダ (= hell-mon のホスト名) を、行に書かれたホスト名ではなく送り元のアドレスから決める。
行に書かれたホスト名は、送る側が自由に書けるため。名前で書かれた送り元は、ここでアドレスにする。

使い方: resolve-senders.py '<JSON>'
  JSON: {"senders": [{"address": "<アドレスか名前、またはその並び>", "host": "<ホスト名>"}, ...], "allowed": ["<受け付ける送り元>", ...]}
出力 (JSON):
  bindings   … [{"ip": "<アドレス>", "hosts": ["<ホスト名>", ...]}, ...]
               ホスト名が 2 つ以上なのは、同じアドレスから届くサーバー (NAT の内側など)
  unresolved … アドレスを引けなかった名前
誤りがあれば理由を表示して 1 で終わる。何も書き換えない。
"""
import ipaddress
import json
import re
import socket
import sys

# フォルダの名前になるので、使える文字を絞る (rsyslog の設定の文字列を閉じる " なども入らない)
HOST_RE = re.compile(r"[a-z0-9][a-z0-9._-]*")


def addresses(text):
    """アドレスならそれ 1 つ、名前なら引けたアドレスすべて。書き方は rsyslog の fromhost-ip と同じ"""
    try:
        return {str(ipaddress.ip_address(text))}
    except ValueError:
        pass
    try:
        found = socket.getaddrinfo(text, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return set()
    return {str(ipaddress.ip_address(info[4][0].split("%")[0])) for info in found}


def networks(allowed):
    """受け付ける送り元をネットワークの並びにする。決められないもの (*.example.com や引けない名前) があれば None"""
    nets = []
    for item in allowed:
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
            continue
        except ValueError:
            pass
        ips = addresses(item)
        if not ips:
            return None
        nets += [ipaddress.ip_network(ip) for ip in ips]
    return nets


def main():
    given = json.loads(sys.argv[1])
    nets = networks(given["allowed"])
    bindings, unresolved, problems = {}, [], []
    for sender in given["senders"]:
        host, given_address = sender["host"].lower(), sender["address"]
        if not HOST_RE.fullmatch(host):
            problems.append(f"ホスト名 {host!r} に使えない文字がある (使えるのは英数字と . _ -)")
            continue
        for address in given_address if isinstance(given_address, list) else [given_address]:
            ips = addresses(address)
            if not ips:
                unresolved.append(address)
                continue
            for ip in ips:
                bindings.setdefault(ip, set()).add(host)
            if nets and not any(ipaddress.ip_address(ip) in net for ip in ips for net in nets):
                problems.append(
                    f"{host} のアドレス {address} が、受け付ける送り元 (hellmon_receiver_allowed) に入っていない。"
                    f"ログが別のアドレスから届くなら、そのアドレスを {host} の logsource_address に書くこと")
    if problems:
        print("受け口の送り元の設定に誤りがあるので、何も変えずに止めた:")
        for problem in problems:
            print("  - " + problem)
        sys.exit(1)
    print(json.dumps({
        "bindings": [{"ip": ip, "hosts": sorted(bindings[ip])} for ip in sorted(bindings)],
        "unresolved": sorted(set(unresolved)),
    }))


main()
