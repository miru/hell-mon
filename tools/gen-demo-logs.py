#!/usr/bin/env python3
"""画面を試すための、作りもののログを書き出す。

    python3 tools/gen-demo-logs.py <出力フォルダ> [--days 7] [--seed 1]

受け口が書くログと同じ `<出力フォルダ>/YYYY/MM/DD/<プログラム名>.log` の形で、今から --days 日前
までの行を作る。アドレスは例示用の範囲 (203.0.113.0/24、198.51.100.0/24、192.0.2.0/24、
2001:db8::/32) と Tailscale の範囲 (100.64.0.0/24) だけを使う。本物のログは読まないし、触らない。
"""

import argparse
import math
import random
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path

JST = timezone(timedelta(hours=9))
MAC = "52:54:00:12:34:56:52:54:00:ab:cd:ef:08:00"
DST = "198.51.100.20"

PORTS = [22, 23, 80, 443, 445, 3389, 5060, 8080, 8443, 6379, 1433, 3306, 5900, 123, 53]
PORT_WEIGHTS = [14, 20, 6, 8, 9, 12, 5, 7, 3, 4, 4, 3, 3, 1, 1]
RULES = ["UFW BLOCK", "nft scanblock in", "nft geoblock in"]
USERS = ["root", "admin", "ubuntu", "test", "oracle", "postgres", "git", "pi", "user", "deploy"]
PATHS_OK = ["/", "/novels/", "/novels/?page=2", "/feed.xml", "/css/site.css", "/favicon.ico", "/about/"]
PATHS_SCAN = ["/wp-login.php", "/.env", "/.git/config", "/phpmyadmin/", "/admin/", "/cgi-bin/luci", "/xmlrpc.php"]
# 自動遮断 (webscan) の印ごとの、登録までの回数と、要求されるパス
WEBSCAN = {
    "probe": (3, 404, PATHS_SCAN),
    "trap": (1, 404, ["/HNAP1", "/boaform/admin/formLogin", "/GponForm/diag_Form", "/cgi-bin/luci/;stok=/locale"]),
    "attack": (1, 444, ["/login", "/search", "/api/items"]),
}
CRS = [("942100", "SQL Injection Attack Detected via libinjection"), ("930120", "OS File Access Attempt"),
       ("932160", "Remote Command Execution: Unix Shell Code Found")]
BAN = timedelta(hours=24)
AGENTS = ["Mozilla/5.0 (Macintosh)", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", "curl/8.5.0", "zgrab/0.x"]
COMMANDS = ["/usr/bin/systemctl status rsyslog", "/usr/bin/journalctl -u nginx -n 50", "/usr/sbin/nft list ruleset", "/usr/bin/apt update"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("out", type=Path)
    ap.add_argument("--days", type=float, default=7)
    ap.add_argument("--seed", type=int, default=1)
    args = ap.parse_args()

    rnd = random.Random(args.seed)
    now = datetime.now(JST).replace(microsecond=0)
    start = now - timedelta(days=args.days)
    lines = defaultdict(list)  # (日付, プログラム名) -> [(時刻, 行)]

    def emit(ts, program, text):
        lines[(ts.strftime("%Y/%m/%d"), program)].append((ts, f"{ts.isoformat()} {text}"))

    # しつこい送信元ほど多く出るように、重みに差を付ける
    scanners = [f"203.0.113.{rnd.randint(1, 254)}" for _ in range(60)]
    scanners += [f"198.51.100.{rnd.randint(30, 254)}" for _ in range(40)]
    scanners += [f"2001:db8::{rnd.randint(1, 0xffff):x}" for _ in range(8)]
    weights = [1 / (i + 1) ** 0.9 for i in range(len(scanners))]
    brute = scanners[:6]
    scanned = {}  # ポートの走査で遮断した送信元 -> 遮断した時刻

    minute = start
    while minute < now:
        hours = (minute - start).total_seconds() / 3600
        # 1 日の波に、ときどき山を重ねる
        wave = 1 + 0.5 * math.sin(minute.hour / 24 * 2 * math.pi)
        burst = 6 if rnd.random() < 0.004 else 1
        ramp = 1 + hours / (args.days * 24) * 0.3

        for _ in range(poisson(rnd, 2.2 * wave * burst * ramp)):
            ts = minute + timedelta(seconds=rnd.randint(0, 59))
            src = rnd.choices(scanners, weights)[0]
            port = rnd.choices(PORTS, PORT_WEIGHTS)[0]
            proto = "UDP" if port in (5060, 123, 53) else "TCP"
            rule = rnd.choices(RULES + ["nft portscan ban"], [10, 5, 4, 1])[0]
            if rule == "nft portscan ban":
                # 遮断中の送信元は捨てられるので、期限まではもう一度登録されない
                net = src.rsplit("::" if ":" in src else ".", 1)[0]
                if any(ts - scanned.get(key, start - BAN) < BAN for key in (src, net)):
                    rule = "UFW BLOCK"
                elif ":" in src or rnd.random() < 0.1:
                    scanned[net] = ts
                    rule = "nft portscan net"
                else:
                    scanned[src] = ts
            sev = "kern.warning" if rule == "UFW BLOCK" else "kern.info"
            src_key, dst = ("SRC", DST) if ":" not in src else ("SRC", "2001:db8:1::20")
            tail = "WINDOW=1024 RES=0x00 SYN URGP=0" if proto == "TCP" else "LEN=37"
            emit(ts, "kernel", f"{sev} kernel: [{rule}] IN=ens3 OUT= MAC={MAC} {src_key}={src} DST={dst} LEN=44 "
                 f"TOS=0x00 PREC=0x00 TTL={rnd.randint(40, 250)} ID={rnd.randint(1, 65535)} PROTO={proto} "
                 f"SPT={rnd.randint(1024, 65535)} DPT={port} {tail}")

        for _ in range(poisson(rnd, 0.35 * burst)):
            ts = minute + timedelta(seconds=rnd.randint(0, 59))
            src, user, pid = rnd.choice(brute), rnd.choice(USERS), rnd.randint(1000, 60000)
            port = rnd.randint(1024, 65535)
            if user == "root":
                emit(ts, "sshd-session", f"auth.info sshd-session[{pid}]: Failed password for root from {src} port {port} ssh2")
            else:
                emit(ts, "sshd-session", f"auth.info sshd-session[{pid}]: Invalid user {user} from {src} port {port}")
                emit(ts + timedelta(seconds=2), "sshd-session",
                     f"auth.info sshd-session[{pid}]: Failed password for invalid user {user} from {src} port {port} ssh2")

        if rnd.random() < 0.004 and 8 <= minute.hour <= 23:
            ts = minute + timedelta(seconds=rnd.randint(0, 50))
            emit(ts, "sshd-session", f"auth.info sshd-session[{rnd.randint(1000, 60000)}]: Accepted publickey for miru "
                 f"from 100.64.0.2 port {rnd.randint(40000, 60000)} ssh2: ED25519 SHA256:examplefingerprintexamplefingerprint0000000")
            for i in range(rnd.randint(0, 3)):
                emit(ts + timedelta(seconds=20 + 15 * i), "sudo",
                     f"authpriv.notice sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND={rnd.choice(COMMANDS)}")

        for _ in range(poisson(rnd, 0.9 * wave)):
            ts = minute + timedelta(seconds=rnd.randint(0, 59))
            scan = rnd.random() < 0.3
            src = rnd.choices(scanners, weights)[0] if scan else f"192.0.2.{rnd.randint(1, 60)}"
            path = rnd.choice(PATHS_SCAN if scan else PATHS_OK)
            status = rnd.choice([404, 404, 403, 400]) if scan else rnd.choices([200, 304, 301, 500], [30, 6, 2, 1])[0]
            stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0900")
            emit(ts, "nginx-access", f'local5.info nginx-access: {src} - - [{stamp}] "GET {path} HTTP/1.1" {status} '
                 f'{rnd.randint(0, 9000)} "-" "{rnd.choice(AGENTS)}"')
        minute += timedelta(minutes=1)

    webscan(random.Random(args.seed + 1), emit, start, now)
    false_positive(emit, start, now)

    total = 0
    for (day, program), rows in sorted(lines.items()):
        path = args.out / day / f"{program}.log"
        path.parent.mkdir(parents=True, exist_ok=True)
        rows = [r for r in rows if r[0] <= now]
        rows.sort(key=lambda r: r[0])
        with path.open("a", encoding="utf-8") as f:
            f.writelines(text + "\n" for _, text in rows)
        total += len(rows)
    print(f"{total} 行を {args.out} に書いた")


def webscan(rnd, emit, start, now):
    """Web の探査と攻撃、その自動遮断、ときどき手での解除"""
    banned = {}  # 送信元か /24 -> 遮断した時刻
    ts = start
    while (ts := ts + timedelta(minutes=rnd.randint(20, 150))) < now:
        net = rnd.choice(["203.0.113", "198.51.100", "192.0.2"])
        src = f"{net}.{rnd.randint(61, 254)}" if rnd.random() < 0.9 else f"2001:db8:{rnd.randint(1, 99):x}:1::5"
        v6 = ":" in src
        target = src[:-1] + "/64" if v6 else src
        if any(ts - banned.get(key, start - BAN) < BAN for key in (target, net)):
            continue
        cls = rnd.choices(list(WEBSCAN), [6, 3, 2])[0]
        hits, status, paths = WEBSCAN[cls]
        for path in rnd.sample(paths, hits):
            ts += timedelta(seconds=1)
            emit(ts, "webscan", f'local7.info webscan {src} {cls} {status} 443 "GET {path}"')
            if cls == "attack":
                rule, msg = rnd.choice(CRS)
                emit(ts, "nginx-error", f'local5.err nginx-error: {ts:%Y/%m/%d %H:%M:%S} [error] 1234#1234: *56 [client {src}] '
                     f'ModSecurity: Access denied with code 444 (phase 2). Matched "Operator `Rx\' with parameter `x\' against '
                     f'variable `ARGS:q\' (Value: `1\' ) [file "/etc/nginx/modsec/rules.conf"] [line "1"] [id "{rule}"] [rev ""] '
                     f'[msg "{msg}"] [data ""] [severity "2"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] '
                     f'[hostname "{DST}"] [uri "{path}"] [unique_id "{int(ts.timestamp())}.1"] [ref ""], client: {src}, '
                     f'server: example.com, request: "GET {path}?q=1 HTTP/1.1", host: "example.com"')
        ts += timedelta(seconds=1)
        banned[target] = ts
        emit(ts, "webscan-ban", f"daemon.info webscan-ban[1025] [webscan ban] SRC={target} CLASS={cls} HITS={hits}")
        near = [key for key, at in banned.items() if key.startswith(net + ".") and ts - at < BAN]
        if not v6 and len(near) >= 2 and rnd.random() < 0.5:
            banned[net] = ts
            emit(ts, "webscan-ban", f"daemon.info webscan-ban[1025] [webscan net] SRC={net}.0/24 SOURCES={len(near)}")
        elif not v6 and rnd.random() < 0.12:
            emit(ts + timedelta(minutes=12), "sudo", "authpriv.notice sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; "
                 f"COMMAND=/usr/sbin/nft delete element inet webscan ban4 {{ {src} }}")


def false_positive(emit, start, now):
    """前から使えていた相手を、WAF の誤検知で遮断した例"""
    src, path = "2001:db8:a:b::25", "/api/items"
    ts, banned = start, now - timedelta(hours=5)
    while ts < banned:
        stamp = ts.strftime("%d/%b/%Y:%H:%M:%S +0900")
        emit(ts, "nginx-access", f'local5.info nginx-access: {src} - - [{stamp}] "POST {path} HTTP/1.1" 200 512 "-" "example-client/1.0"')
        ts += timedelta(minutes=47)
    emit(banned, "webscan", f'local7.info webscan {src} attack 403 443 "POST {path}"')
    emit(banned, "nginx-error", f'local5.err nginx-error: {banned:%Y/%m/%d %H:%M:%S} [error] 1234#1234: *57 [client {src}] '
         'ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Rx\' with parameter `x\' against '
         'variable `ARGS:json.text\' (Value: `1\' ) [file "/etc/nginx/modsec/rules.conf"] [line "1"] [id "932160"] [rev ""] '
         '[msg "Remote Command Execution: Unix Shell Code Found"] [data ""] [severity "2"] [ver "OWASP_CRS/4.0.0"] '
         f'[maturity "0"] [accuracy "0"] [hostname "{DST}"] [uri "{path}"] [unique_id "{int(banned.timestamp())}.2"] [ref ""], '
         f'client: {src}, server: example.com, request: "POST {path} HTTP/1.1", host: "example.com"')
    emit(banned + timedelta(seconds=1), "webscan-ban", "daemon.info webscan-ban[1025] [webscan ban] SRC=2001:db8:a:b::/64 CLASS=attack HITS=1")


def poisson(rnd, mean):
    limit, k, p = math.exp(-mean), 0, 1.0
    while True:
        p *= rnd.random()
        if p <= limit:
            return k
        k += 1


if __name__ == "__main__":
    main()
