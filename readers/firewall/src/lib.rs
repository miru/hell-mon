//! ファイアウォールのカーネルログ (`kernel.log`)。
//!
//! UFW と nftables (helium-audit の規則を含む) が書く遮断の行を読む。本文は接頭辞のあとに netfilter の
//! `KEY=VALUE` が並ぶ:
//!
//! ```text
//! [UFW BLOCK] IN=ens3 OUT= MAC=… SRC=203.0.113.5 DST=198.51.100.20 … PROTO=TCP SPT=51234 DPT=3389 … SYN URGP=0
//! ```
//!
//! 決まった接頭辞は 8 種類 (UFW と、helium-audit と hell-audit の nftables): `[UFW BLOCK]`、
//! `[nft scanblock in|out]`、`[nft geoblock in|out]`、`[nft portscan ban|net]`、`[nft manual in]`。
//!
//! そのほかの netfilter のログ (接頭辞のあとに `IN=… OUT=…` が続く行) も読む。RHEL 系の
//! firewalld が `LogDenied` で書く接頭辞は、firewalld のソース (`src/firewall/core/nftables.py`)
//! のとおり次の形:
//!
//! ```text
//! filter_IN_public_REJECT: IN=eth0 OUT= MAC=… SRC=… DST=… … PROTO=TCP SPT=… DPT=22 …
//! filter_<IN|FWD|OUT|PRE|POST>_<ゾーン>_<DROP|REJECT>:   ゾーンの既定の拒否
//! filter_<ポリシー>_<DROP|REJECT>:                      ポリシーの拒否
//! FINAL_REJECT: / STATE_INVALID_DROP: / rpfilter_DROP: / <表>_<ポリシー>_ICMP_BLOCK: / RFC3964_IPv4_REJECT:
//! ```
//!
//! 自分で書いた nftables や iptables の `log prefix "…"` の行は、接頭辞を `prefix` に入れ、
//! 接頭辞の言葉 (drop / reject / accept など) から動きを決める。カーネルのそれ以外の行は扱わない。

use std::net::IpAddr;
use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

pub const KIND: &str = "firewall";

static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(UFW BLOCK|nft (?:scanblock|geoblock) (?:in|out)|nft manual in|nft portscan (?:ban|net))\] ")
        .unwrap()
});

/// 決まった接頭辞以外の netfilter のログ。先頭のカーネルの時刻 (`[12345.678901]`) を除いた残りの、
/// `IN=` の前までが接頭辞 (無いこともある)。接頭辞の長さは nftables でも iptables でも 127 バイトまで
static NETFILTER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(?:\[\s*\d+\.\d+\]\s*)?(.{0,128}?)\s*IN=\S* OUT=\S*").unwrap());

/// firewalld のゾーンの拒否: `filter_IN_public_REJECT`
static FIREWALLD_ZONE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^filter_(IN|FWD|OUT|PRE|POST)_([A-Za-z0-9_-]+)_(DROP|REJECT):?$").unwrap()
});

/// firewalld のポリシーの拒否: `filter_allow-host-ipv6_REJECT`
static FIREWALLD_POLICY: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^filter_([A-Za-z0-9_-]+)_(DROP|REJECT):?$").unwrap());

/// firewalld が決まった名前で書くもの
const FIREWALLD_FIXED: &[(&str, &str)] = &[
    ("FINAL_REJECT:", "reject"),
    ("STATE_INVALID_DROP:", "drop"),
    ("rpfilter_DROP:", "drop"),
    ("RFC3964_IPv4_REJECT:", "reject"),
];

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rule",
        ty: FieldType::String,
        description: "記録したルール: ufw / scanblock / geoblock / manual / portscan_ban / \
                      portscan_net (UFW と、helium-audit と hell-audit の nft)、firewalld、log (自分で書いた log prefix の行)",
    },
    FieldSpec {
        name: "prefix",
        ty: FieldType::String,
        description: "ログの接頭辞 (決まったもの以外)。`filter_IN_public_REJECT:` など",
    },
    FieldSpec {
        name: "zone",
        ty: FieldType::String,
        description: "firewalld のゾーン (public など)",
    },
    FieldSpec {
        name: "policy",
        ty: FieldType::String,
        description: "firewalld のポリシー",
    },
    FieldSpec {
        name: "direction",
        ty: FieldType::String,
        description: "in (受信) または out (送信)",
    },
    FieldSpec {
        name: "in_if",
        ty: FieldType::String,
        description: "受信インターフェース",
    },
    FieldSpec {
        name: "out_if",
        ty: FieldType::String,
        description: "送信インターフェース",
    },
    FieldSpec {
        name: "tcp_flags",
        ty: FieldType::String,
        description: "TCP フラグ (SYN、ACK など。空白区切り)",
    },
    FieldSpec {
        name: "mark",
        ty: FieldType::String,
        description: "パケットの fwmark (0x80000 は Tailscale 自身の通信)",
    },
    FieldSpec {
        name: "icmp_type",
        ty: FieldType::Number,
        description: "ICMP のタイプ",
    },
];

#[derive(Debug, Default, Clone, Copy)]
pub struct FirewallParser;

impl Parser for FirewallParser {
    fn id(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        "2"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["kernel"]
    }

    fn matches(&self, rec: &Record<'_>) -> bool {
        rec.env.program == "kernel" && (PREFIX.is_match(rec.env.msg) || is_netfilter(rec.env.msg))
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        match PREFIX.captures(rec.env.msg) {
            Some(caps) => parse_known(rec, &caps),
            None => parse_other(rec),
        }
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// netfilter のログの形か (`IN=` と `OUT=` に続いて `SRC=` がある)
fn is_netfilter(msg: &str) -> bool {
    NETFILTER
        .find(msg)
        .is_some_and(|m| msg[m.end()..].contains(" SRC="))
}

/// 決まった接頭辞の行 (UFW と helium-audit の nft)
fn parse_known(rec: &Record<'_>, caps: &regex::Captures<'_>) -> Result<Vec<LogEvent>, ParseError> {
    {
        let whole = caps.get(0).unwrap();
        let (rule, direction, action, severity) = match &caps[1] {
            "UFW BLOCK" => ("ufw", "in", "drop", Severity::Info),
            "nft scanblock in" => ("scanblock", "in", "drop", Severity::Info),
            "nft geoblock in" => ("geoblock", "in", "drop", Severity::Info),
            "nft manual in" => ("manual", "in", "drop", Severity::Info),
            // 送信方向の遮断は、サーバーの中から遮断先へ出ようとした通信なので目立たせる
            "nft scanblock out" => ("scanblock", "out", "drop", Severity::Warn),
            "nft geoblock out" => ("geoblock", "out", "drop", Severity::Warn),
            "nft portscan ban" => ("portscan_ban", "in", "ban", Severity::Notice),
            "nft portscan net" => ("portscan_net", "in", "ban", Severity::Notice),
            other => return Err(ParseError::new(format!("知らない接頭辞: {other}"))),
        };
        let mut ev = packet(rec, &rec.env.msg[whole.end()..])?;
        ev.action = Some(action.to_owned());
        ev.severity = severity;
        ev.attr("rule", rule).attr("direction", direction);
        Ok(vec![ev])
    }
}

/// 決まった接頭辞以外の netfilter のログ (firewalld、自分で書いた log prefix)
fn parse_other(rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
    let caps = NETFILTER
        .captures(rec.env.msg)
        .ok_or_else(|| ParseError::new("netfilter のログでない"))?;
    let prefix = caps[1].trim();
    let rest = &rec.env.msg[caps.get(1).unwrap().end()..];
    let mut ev = packet(rec, rest)?;

    let direction = if ev.attrs.contains_key("in_if") {
        "in"
    } else {
        "out"
    };
    let mut rule = "log";
    let action;
    if let Some(c) = FIREWALLD_ZONE.captures(prefix) {
        rule = "firewalld";
        action = c[3].to_ascii_lowercase();
        let chain = match &c[1] {
            "OUT" | "POST" => "out",
            _ => "in",
        };
        ev.attr("zone", &c[2]).attr("direction", chain);
    } else if let Some((_, a)) = FIREWALLD_FIXED.iter().find(|(p, _)| *p == prefix) {
        rule = "firewalld";
        action = (*a).to_owned();
        ev.attr("direction", direction);
    } else if prefix.ends_with("_ICMP_BLOCK:") {
        rule = "firewalld";
        action = "reject".to_owned();
        ev.attr("direction", direction);
    } else if let Some(c) = FIREWALLD_POLICY.captures(prefix) {
        rule = "firewalld";
        action = c[2].to_ascii_lowercase();
        ev.attr("policy", &c[1]).attr("direction", direction);
    } else {
        // ufw のほかの記録 ([UFW ALLOW]、[UFW LIMIT BLOCK]、[UFW AUDIT] など)
        if prefix.starts_with("[UFW ") {
            rule = "ufw";
        }
        action = action_of(prefix).to_owned();
        ev.attr("direction", direction);
    }
    // 送信方向の遮断は、サーバーの中から外へ出ようとした通信なので目立たせる
    ev.severity = match (action.as_str(), direction) {
        ("drop" | "reject", "out") => Severity::Warn,
        _ => Severity::Info,
    };
    ev.action = Some(action);
    ev.attr("rule", rule);
    if !prefix.is_empty() {
        ev.attr("prefix", prefix.chars().take(128).collect::<String>());
    }
    Ok(vec![ev])
}

/// 自分で付けた接頭辞の言葉から、動きを決める。分からなければ `log` (記録しただけ)
fn action_of(prefix: &str) -> &'static str {
    let p = prefix.to_ascii_lowercase();
    let has = |words: &[&str]| words.iter().any(|w| p.contains(w));
    if has(&["reject"]) {
        "reject"
    } else if has(&["drop", "block", "deny", "denied", "ban"]) {
        "drop"
    } else if has(&["accept", "allow", "pass"]) {
        "accept"
    } else {
        "log"
    }
}

/// 接頭辞のあとの `KEY=VALUE` を読み、パケットの項目を埋めたイベントを作る
fn packet(rec: &Record<'_>, rest: &str) -> Result<LogEvent, ParseError> {
    {
        let mut kv = Fields::default();
        for token in rest.split_ascii_whitespace() {
            // ICMP エラーは `[SRC=… DST=… ]` の形で元のパケットを続ける。外側だけ読む
            if token.starts_with('[') {
                break;
            }
            match token.split_once('=') {
                Some((key, value)) => kv.set(key, value),
                None if is_tcp_flag(token) => kv.flags.push(token),
                None => {}
            }
        }

        let mut ev = LogEvent::from_record(rec, KIND);
        ev.src_ip = Some(ip(kv.src, "SRC")?);
        ev.dst_ip = Some(ip(kv.dst, "DST")?);
        ev.proto = Some(
            kv.proto
                .filter(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_alphanumeric()))
                .ok_or_else(|| ParseError::new("PROTO がない"))?
                .to_ascii_lowercase(),
        );
        ev.src_port = port(kv.spt, "SPT")?;
        ev.dst_port = port(kv.dpt, "DPT")?;
        if let Some(v) = kv.in_if.filter(|v| !v.is_empty()) {
            ev.attr("in_if", v);
        }
        if let Some(v) = kv.out_if.filter(|v| !v.is_empty()) {
            ev.attr("out_if", v);
        }
        if !kv.flags.is_empty() {
            ev.attr("tcp_flags", kv.flags.join(" "));
        }
        if let Some(v) = kv.mark {
            ev.attr("mark", v);
        }
        if let Some(v) = kv.icmp_type.and_then(|v| v.parse::<u8>().ok()) {
            ev.attr("icmp_type", v);
        }
        Ok(ev)
    }
}

/// 最初に現れた値だけを覚える
#[derive(Default)]
struct Fields<'a> {
    in_if: Option<&'a str>,
    out_if: Option<&'a str>,
    src: Option<&'a str>,
    dst: Option<&'a str>,
    proto: Option<&'a str>,
    spt: Option<&'a str>,
    dpt: Option<&'a str>,
    mark: Option<&'a str>,
    icmp_type: Option<&'a str>,
    flags: Vec<&'a str>,
}

impl<'a> Fields<'a> {
    fn set(&mut self, key: &str, value: &'a str) {
        let slot = match key {
            "IN" => &mut self.in_if,
            "OUT" => &mut self.out_if,
            "SRC" => &mut self.src,
            "DST" => &mut self.dst,
            "PROTO" => &mut self.proto,
            "SPT" => &mut self.spt,
            "DPT" => &mut self.dpt,
            "MARK" => &mut self.mark,
            "TYPE" => &mut self.icmp_type,
            _ => return,
        };
        slot.get_or_insert(value);
    }
}

fn is_tcp_flag(token: &str) -> bool {
    matches!(
        token,
        "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG" | "ECE" | "CWR"
    )
}

fn ip(value: Option<&str>, key: &str) -> Result<IpAddr, ParseError> {
    value
        .ok_or_else(|| ParseError::new(format!("{key} がない")))?
        .parse()
        .map_err(|_| ParseError::new(format!("{key} が IP アドレスでない")))
}

fn port(value: Option<&str>, key: &str) -> Result<Option<u16>, ParseError> {
    value
        .map(|v| {
            v.parse()
                .map_err(|_| ParseError::new(format!("{key} がポート番号でない")))
        })
        .transpose()
}
