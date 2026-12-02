//! ファイアウォールのカーネルログ (`kernel.log`)。
//!
//! helium の UFW と nftables が書く遮断の行を読む。本文は接頭辞のあとに netfilter の
//! `KEY=VALUE` が並ぶ:
//!
//! ```text
//! [UFW BLOCK] IN=ens3 OUT= MAC=… SRC=203.0.113.5 DST=198.51.100.20 … PROTO=TCP SPT=51234 DPT=3389 … SYN URGP=0
//! ```
//!
//! 接頭辞は 7 種類: `[UFW BLOCK]`、`[nft scanblock in|out]`、`[nft geoblock in|out]`、
//! `[nft portscan ban|net]`。カーネルのそれ以外の行は扱わない。

use std::net::IpAddr;
use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

pub const KIND: &str = "firewall";

static PREFIX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\[(UFW BLOCK|nft (?:scanblock|geoblock) (?:in|out)|nft portscan (?:ban|net))\] ")
        .unwrap()
});

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "rule",
        ty: FieldType::String,
        description: "遮断したルール: ufw / scanblock / geoblock / portscan_ban / portscan_net",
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
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["kernel"]
    }

    fn matches(&self, rec: &Record<'_>) -> bool {
        rec.env.program == "kernel" && PREFIX.is_match(rec.env.msg)
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let caps = PREFIX
            .captures(rec.env.msg)
            .ok_or_else(|| ParseError::new("遮断の接頭辞がない"))?;
        let whole = caps.get(0).unwrap();
        let (rule, direction, action, severity) = match &caps[1] {
            "UFW BLOCK" => ("ufw", "in", "drop", Severity::Info),
            "nft scanblock in" => ("scanblock", "in", "drop", Severity::Info),
            "nft geoblock in" => ("geoblock", "in", "drop", Severity::Info),
            // 送信方向の遮断は、helium の中から遮断先へ出ようとした通信なので目立たせる
            "nft scanblock out" => ("scanblock", "out", "drop", Severity::Warn),
            "nft geoblock out" => ("geoblock", "out", "drop", Severity::Warn),
            "nft portscan ban" => ("portscan_ban", "in", "ban", Severity::Notice),
            "nft portscan net" => ("portscan_net", "in", "ban", Severity::Notice),
            other => return Err(ParseError::new(format!("知らない接頭辞: {other}"))),
        };

        let mut kv = Fields::default();
        for token in rec.env.msg[whole.end()..].split_ascii_whitespace() {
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
        ev.action = Some(action.to_owned());
        ev.severity = severity;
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
        ev.attr("rule", rule).attr("direction", direction);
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
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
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
