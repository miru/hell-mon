#!/usr/bin/env python3
"""受け口を置く前に、ほかの受け口とぶつからないかを確かめる (roles/log_receiver が実行する)。

ぶつかるもの:
  - 同じポートを、ほかのプロセスがすでに待ち受けている
  - ほかの rsyslog の設定 (Linux の /etc/rsyslog.d/、macOS の LaunchDaemons から起動される rsyslogd)
    が同じポートで受けている (いま止まっていても、起動するときにぶつかる)
  - 保存先のフォルダが、ほかのユーザーのもの (ほかの受け口が書いている場所)
見つけたら理由を表示して 1 で終わる。何も書き換えない。

使い方: check-conflicts.py <linux|macos> <ポート> <保存先> <自分の設定ファイル> <自分のユーザー> [<自分の launchd のラベル>]
"""
import glob
import os
import plistlib
import pwd
import re
import subprocess
import sys

system, port, receiver_dir, own_conf, own_user = sys.argv[1:6]
own_label = sys.argv[6] if len(sys.argv) > 6 else ""
problems = []

INPUT_RE = re.compile(r"\binput\s*\(([^)]*)\)", re.I | re.S)
LEGACY_RE = re.compile(r"^\s*\$(?:InputTCPServerRun|InputRELPServerRun)\s+(\d+)", re.I | re.M)


def conf_ports(path):
    """rsyslog の設定ファイルが TCP で待ち受けるポート (include は追わない)"""
    try:
        text = open(path, encoding="utf-8", errors="replace").read()
    except OSError:
        return set()
    text = "\n".join(l for l in text.splitlines() if not l.lstrip().startswith("#"))
    ports = set(LEGACY_RE.findall(text))
    for body in INPUT_RE.findall(text):
        if re.search(r'type\s*=\s*"(imtcp|imrelp|imptcp)"', body, re.I):
            m = re.search(r'\bport\s*=\s*"?(\d+)', body, re.I)
            if m:
                ports.add(m.group(1))
    return ports


def lsof_listeners(port):
    """(コマンド, pid, ユーザー) の一覧。lsof が無ければ None"""
    try:
        out = subprocess.run(["lsof", "-nP", f"-iTCP:{port}", "-sTCP:LISTEN", "-Fpcu"],
                             capture_output=True, text=True).stdout
    except FileNotFoundError:
        return None
    found, cur = [], None
    for line in out.splitlines():
        if line.startswith("p"):
            cur = {"pid": line[1:], "cmd": "?", "user": "?"}
            found.append(cur)
        elif cur is not None and line.startswith("c"):
            cur["cmd"] = line[1:]
        elif cur is not None and line.startswith("u"):
            try:
                cur["user"] = pwd.getpwuid(int(line[1:])).pw_name
            except (KeyError, ValueError):
                cur["user"] = line[1:]
    return [(l["cmd"], l["pid"], l["user"]) for l in found]


def ss_listeners(port):
    try:
        out = subprocess.run(["ss", "-Hltnp", f"sport = :{port}"], capture_output=True, text=True).stdout
    except FileNotFoundError:
        return None
    found = []
    for line in out.splitlines():
        procs = re.findall(r'"([^"]+)",pid=(\d+)', line) or [("?", "?")]
        found += [(name, pid, "?") for name, pid in procs]
    return found


# 1. ほかのプロセスが待ち受けている
if system == "macos":
    listeners = lsof_listeners(port) or []
    others = [l for l in listeners if l[2] != own_user]
else:
    listeners = ss_listeners(port)
    if listeners is None:
        listeners = lsof_listeners(port)
    if listeners is None:
        print(f"注意: ss も lsof も無いので、{port}/tcp を待ち受けているプロセスは確かめていない")
        listeners = []
    # OS の rsyslog が待ち受けているのはよい (自分の設定のときもある。ほかの設定かは下の 2 で見る)
    others = [l for l in listeners if l[0] not in ("rsyslogd", "rs:main Q:Reg", "in:imtcp")]
for cmd, pid, user in others:
    problems.append(f"{port}/tcp を、ほかのプロセス ({cmd}、pid {pid}、ユーザー {user}) が待ち受けている")

# 2. ほかの rsyslog の設定が同じポートで受けている
if system == "macos":
    for plist in sorted(glob.glob("/Library/LaunchDaemons/*.plist") + glob.glob("/Library/LaunchAgents/*.plist")):
        try:
            with open(plist, "rb") as f:
                d = plistlib.load(f)
        except Exception:
            continue
        if d.get("Label") == own_label:
            continue
        args = d.get("ProgramArguments") or ([d["Program"]] if "Program" in d else [])
        if not any("rsyslog" in str(a) for a in args):
            continue
        for conf in [a for a in args if str(a).endswith(".conf")]:
            if os.path.realpath(conf) == os.path.realpath(own_conf):
                continue
            if port in conf_ports(conf):
                problems.append(f"{plist} ({d.get('Label')}) の rsyslog が、設定 {conf} で同じ {port}/tcp を受けている")
else:
    for conf in ["/etc/rsyslog.conf"] + sorted(glob.glob("/etc/rsyslog.d/*.conf")):
        if os.path.realpath(conf) == os.path.realpath(own_conf):
            continue
        if port in conf_ports(conf):
            problems.append(f"{conf} が、同じ {port}/tcp で受けている")

# 3. 保存先のフォルダが、ほかのユーザーのもの
if os.path.isdir(receiver_dir):
    owner = pwd.getpwuid(os.stat(receiver_dir).st_uid).pw_name
    if system == "macos" and owner not in (own_user, "root"):
        problems.append(f"保存先 {receiver_dir} は {owner} のもの (ほかの受け口が書いている場所かもしれない)")

if problems:
    print("ほかの受け口とぶつかるので、何も変えずに止めた:")
    for p in problems:
        print("  - " + p)
    print("hellmon_receiver_port や hellmon_receiver_dir を別の値にすること")
    sys.exit(1)
print("ok")
