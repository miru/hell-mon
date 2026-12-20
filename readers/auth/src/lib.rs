//! 認証のログ: SSH のログイン (`sshd-session.log`) と sudo の実行 (`sudo.log`)。
//!
//! ```text
//! sshd-session[1234]: Accepted publickey for miru from 100.64.1.2 port 50000 ssh2: ED25519 SHA256:…
//! sshd-session[1240]: Failed password for invalid user admin from 203.0.113.9 port 4242 ssh2
//! sshd-session[1241]: Invalid user admin from 203.0.113.9 port 4242
//! sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/systemctl status rsyslog
//! ```
//!
//! ユーザー名やコマンドは外から来た文字列で、空白や `from` を含むこともある。行末側から決めて読む。

use std::net::IpAddr;
use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use ipnet::IpNet;
use regex::Regex;

pub const SSHD_KIND: &str = "sshd";
pub const SUDO_KIND: &str = "sudo";

/// `attrs` に入れる文字列の上限 (文字数)
const MAX_TEXT: usize = 1024;

static ACCEPTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Accepted (\S+) for (.*) from (\S+) port (\d+) ssh2(?:: (\S+) (\S+))?$").unwrap()
});
static FAILED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+) ssh2").unwrap()
});
static INVALID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^Invalid user (.*) from (\S+) port (\d+)$").unwrap());

const SSHD_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "user",
        ty: FieldType::String,
        description: "ログインしようとしたユーザー名",
    },
    FieldSpec {
        name: "method",
        ty: FieldType::String,
        description: "認証の方式 (publickey、password など)",
    },
    FieldSpec {
        name: "invalid_user",
        ty: FieldType::Bool,
        description: "そのサーバーに存在しないユーザー名か",
    },
    FieldSpec {
        name: "tailnet",
        ty: FieldType::Bool,
        description: "接続元が Tailscale のアドレスか",
    },
    FieldSpec {
        name: "trusted",
        ty: FieldType::Bool,
        description: "接続元が信頼するネットワーク (設定の [sshd] trusted_networks) のアドレスか",
    },
    FieldSpec {
        name: "key_type",
        ty: FieldType::String,
        description: "公開鍵の種類",
    },
    FieldSpec {
        name: "key_fingerprint",
        ty: FieldType::String,
        description: "公開鍵のフィンガープリント",
    },
];

/// 信頼するネットワークの既定: ループバック、プライベートアドレス (RFC 1918、IPv6 の ULA)、
/// リンクローカル、CGNAT の範囲 (100.64.0.0/10。Tailscale もここを使う)。
/// Tailscale の IPv6 (fd7a:115c:a1e0::/48) は ULA に入る。
pub const DEFAULT_TRUSTED_NETWORKS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
];

/// [`DEFAULT_TRUSTED_NETWORKS`] を読んだもの
pub fn default_trusted_networks() -> Vec<IpNet> {
    DEFAULT_TRUSTED_NETWORKS
        .iter()
        .map(|n| n.parse().expect("既定のネットワークの書き方"))
        .collect()
}

/// SSH のログイン。成功 (`login_ok`)、失敗 (`login_fail`)、存在しないユーザー (`invalid_user`) を出す。
///
/// 信頼するネットワークの外からログインできたときは `alert` にする (SSH を VPN などの内側にだけ開けている
/// 環境では、外からのログインは 1 件でも異常)。外からのログインが普通の環境では、設定の
/// `[sshd] trusted_networks` に `["0.0.0.0/0", "::/0"]` を書くと、すべて `info` になる。
#[derive(Debug, Clone)]
pub struct SshdParser {
    trusted: Vec<IpNet>,
}

impl Default for SshdParser {
    fn default() -> Self {
        SshdParser::new(default_trusted_networks())
    }
}

impl SshdParser {
    pub fn new(trusted: Vec<IpNet>) -> Self {
        SshdParser { trusted }
    }

    fn is_trusted(&self, ip: IpAddr) -> bool {
        // ::ffff:a.b.c.d の形の IPv4 も IPv4 として見る
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        self.trusted.iter().any(|n| n.contains(&ip))
    }
}

impl Parser for SshdParser {
    fn id(&self) -> &'static str {
        SSHD_KIND
    }

    fn version(&self) -> &'static str {
        "2"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["sshd-session", "sshd"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let msg = rec.env.msg;
        let mut ev = LogEvent::from_record(rec, SSHD_KIND);

        if let Some(c) = ACCEPTED.captures(msg) {
            let src = self.peer(&mut ev, &c[3], &c[4])?;
            ev.action = Some("login_ok".to_owned());
            // 信頼するネットワークの外からのログインは 1 件でも異常として目立たせる
            ev.severity = if self.is_trusted(src) {
                Severity::Info
            } else {
                Severity::Alert
            };
            ev.attr("user", clip(&c[2])).attr("method", &c[1]);
            if let (Some(ty), Some(fp)) = (c.get(5), c.get(6)) {
                ev.attr("key_type", ty.as_str())
                    .attr("key_fingerprint", clip(fp.as_str()));
            }
        } else if let Some(c) = FAILED.captures(msg) {
            self.peer(&mut ev, &c[4], &c[5])?;
            ev.action = Some("login_fail".to_owned());
            ev.severity = Severity::Notice;
            ev.attr("user", clip(&c[3])).attr("method", &c[1]);
            if c.get(2).is_some() {
                ev.attr("invalid_user", true);
            }
        } else if let Some(c) = INVALID.captures(msg) {
            self.peer(&mut ev, &c[2], &c[3])?;
            ev.action = Some("invalid_user".to_owned());
            ev.severity = Severity::Notice;
            ev.attr("user", clip(&c[1])).attr("invalid_user", true);
        } else {
            // 接続の開閉や PAM のセッションなど。今は記録しない
            return Ok(Vec::new());
        }
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        SSHD_FIELDS
    }
}

impl SshdParser {
    /// 接続元を入れ、`tailnet` と `trusted` を付ける
    fn peer(&self, ev: &mut LogEvent, ip: &str, port: &str) -> Result<IpAddr, ParseError> {
        let ip: IpAddr = ip
            .parse()
            .map_err(|_| ParseError::new("接続元が IP アドレスでない"))?;
        let port: u16 = port
            .parse()
            .map_err(|_| ParseError::new("接続元のポート番号が範囲外"))?;
        ev.src_ip = Some(ip);
        ev.src_port = Some(port);
        ev.attr("tailnet", is_tailnet(ip))
            .attr("trusted", self.is_trusted(ip));
        Ok(ip)
    }
}

/// Tailscale が配るアドレス (100.64.0.0/10 と fd7a:115c:a1e0::/48)
pub fn is_tailnet(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            a == 100 && (b & 0xc0) == 64
        }
        IpAddr::V6(v6) => v6.segments()[..3] == [0xfd7a, 0x115c, 0xa1e0],
    }
}

const SUDO_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "user",
        ty: FieldType::String,
        description: "sudo を実行したユーザー",
    },
    FieldSpec {
        name: "run_as",
        ty: FieldType::String,
        description: "コマンドを実行する先のユーザー",
    },
    FieldSpec {
        name: "command",
        ty: FieldType::String,
        description: "実行したコマンド",
    },
    FieldSpec {
        name: "tty",
        ty: FieldType::String,
        description: "端末",
    },
    FieldSpec {
        name: "pwd",
        ty: FieldType::String,
        description: "実行したディレクトリ",
    },
    FieldSpec {
        name: "reason",
        ty: FieldType::String,
        description: "拒否された理由 (sudo_denied のとき)",
    },
];

/// sudo の実行。通った実行 (`sudo`) と拒否 (`sudo_denied`) を出す。
#[derive(Debug, Default, Clone, Copy)]
pub struct SudoParser;

impl Parser for SudoParser {
    fn id(&self) -> &'static str {
        SUDO_KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["sudo"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let msg = rec.env.msg;
        // PAM のセッション開閉 (`pam_unix(sudo:session): …`) は記録しない
        if msg.starts_with("pam_") {
            return Ok(Vec::new());
        }
        let (user, rest) = msg
            .split_once(" : ")
            .ok_or_else(|| ParseError::new("「ユーザー : 」で始まっていない"))?;
        // コマンドは ` ; ` を含みうるので、COMMAND= から行末までを取る
        let (head, command) = rest
            .split_once("COMMAND=")
            .ok_or_else(|| ParseError::new("COMMAND がない"))?;

        let mut ev = LogEvent::from_record(rec, SUDO_KIND);
        ev.attr("user", clip(user.trim()))
            // 引数の無いコマンドは `COMMAND=/usr/bin/zsh ` のように空白で終わる
            .attr("command", clip(command.trim_end()));
        let mut reasons = Vec::new();
        // 拒否の理由は、最初の `KEY=` の前にだけ書かれる。その後ろの `KEY=` でない部分は、
        // ` ; ` を含むディレクトリの名前 (PWD) などの続きで、使う人が自由に決められる
        let mut in_items = false;
        for part in head.split(" ; ").map(str::trim).filter(|p| !p.is_empty()) {
            let part = part.trim_end_matches(';').trim_end();
            let (key, value) = match part.split_once('=') {
                Some(("TTY", v)) => ("tty", v),
                Some(("PWD", v)) => ("pwd", v),
                Some(("USER", v)) => ("run_as", v),
                Some(_) => {
                    in_items = true;
                    continue;
                }
                None => {
                    if !in_items {
                        reasons.push(part);
                    }
                    continue;
                }
            };
            in_items = true;
            ev.attr(key, clip(value));
        }
        if reasons.is_empty() {
            ev.action = Some("sudo".to_owned());
            ev.severity = Severity::Info;
        } else {
            ev.action = Some("sudo_denied".to_owned());
            ev.severity = Severity::Warn;
            ev.attr("reason", clip(&reasons.join("; ")));
        }
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        SUDO_FIELDS
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tailnet_ranges() {
        assert!(is_tailnet("100.64.0.1".parse().unwrap()));
        assert!(is_tailnet("100.127.255.254".parse().unwrap()));
        assert!(!is_tailnet("100.128.0.1".parse().unwrap()));
        assert!(!is_tailnet("100.63.255.255".parse().unwrap()));
        assert!(!is_tailnet("203.0.113.9".parse().unwrap()));
        assert!(is_tailnet("fd7a:115c:a1e0::1".parse().unwrap()));
        assert!(!is_tailnet("2001:db8::1".parse().unwrap()));
    }

    #[test]
    fn trusted_networks() {
        let p = SshdParser::default();
        for ip in [
            "100.64.0.1",
            "10.1.2.3",
            "192.168.1.1",
            "127.0.0.1",
            "fd7a:115c:a1e0::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(p.is_trusted(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "203.0.113.9",
            "8.8.8.8",
            "2001:db8::1",
            "::ffff:203.0.113.9",
        ] {
            assert!(!p.is_trusted(ip.parse().unwrap()), "{ip}");
        }
        let all = SshdParser::new(vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()]);
        assert!(all.is_trusted("203.0.113.9".parse().unwrap()));
        let none = SshdParser::new(Vec::new());
        assert!(!none.is_trusted("100.64.0.1".parse().unwrap()));
    }
}
