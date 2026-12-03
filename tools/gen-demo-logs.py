#!/usr/bin/env python3
"""画面を試すための、作りもののログを書き出す。

    python3 tools/gen-demo-logs.py <出力フォルダ> [--days 7] [--seed 1]

helium のログと同じ `<出力フォルダ>/YYYY/MM/DD/<プログラム名>.log` の形で、今から --days 日前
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


def poisson(rnd, mean):
    limit, k, p = math.exp(-mean), 0, 1.0
    while True:
        p *= rnd.random()
        if p <= limit:
            return k
        k += 1


if __name__ == "__main__":
    main()
