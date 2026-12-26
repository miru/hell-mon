//! helium-audit の Web 探査の自動遮断 (server/webscan、2026-12-03 から) のログ。
//!
//! 2 つのファイルを読む。
//!
//! `webscan.log`: nginx が印を付けた要求だけを書く (`log_format webscan escape=json`):
//!
//! ```text
//! 203.0.113.5 probe 404 443 "GET /.env"
//! 203.0.113.5 trap 404 443 "GET /HNAP1"
//! 203.0.113.5 bad 400 80 " "
//! ```
//!
//! 並びは「送信元 印 応答コード 受けたポート "方式 パス"」。印は `probe` (無いものを探すパス)、
//! `trap` (そのサーバーに無い機器やアプリだけが持つパス。2026-12-14 から)、`bad` (壊れた要求)、
//! `waf` (ModSecurity が止めた、406)、`attack` (ModSecurity が重大な攻撃として止めた、444)。
//! hell-audit の role は、どれにも当たらない 404 に、弱い印 `notfound` を付ける (パスのクエリは書かない)。
//! 引用符の中は JSON の文字列としてエスケープされている。
//!
//! `webscan-ban.log`: 常駐の `webscan-ban` が数えて nft の `inet webscan` に登録した記録:
//!
//! ```text
//! [webscan ban] SRC=203.0.113.5 CLASS=probe HITS=3
//! [webscan net] SRC=203.0.113.0/24 SOURCES=2
//! [webscan restore] SRC=2001:db8:1:2::/64 REMAINING=77937
//! [webscan skip] SRC=100.64.0.22 REASON=tailnet
//! [webscan start] allow=3 probe>=3 bad>=10 waf>=3 attack>=1 window=600s net>=2
//! [webscan error] nft add ban4 203.0.113.5: …
//! journalctl exited (1)
//! ```
//!
//! hell-audit の role (`hell_defense_webscan`) の `hell-defense-webscan-ban` は、同じ形に、遮断の長さと、
//! 続けて何回目かを足して書く (表は `inet hell_webscan`):
//!
//! ```text
//! [webscan ban] SRC=203.0.113.5 CLASS=probe HITS=3 SECONDS=604800 TIMES=2
//! [webscan net] SRC=203.0.113.0/24 SOURCES=2 SECONDS=86400
//! [webscan restore] SRC=203.0.113.5 REMAINING=77937 SECONDS=604800
//! ```
//!
//! 長い時間や、404 の違うパスで数えた遮断には、規則と、数えた秒数が付く。遮断に使っていない規則に
//! 届いたことは `watch` に書く (遮断はしていない。`ALSO` は、ほかの印も付いているか):
//!
//! ```text
//! [webscan ban] SRC=203.0.113.5 CLASS=probe HITS=3 RULE=probe_slow WINDOW=86400 SECONDS=86400 TIMES=1
//! [webscan watch] SRC=203.0.113.9 RULE=notfound COUNT=20 WINDOW=600 ALSO=no
//! ```
//!
//! ポートの走査 (`hell_defense_portscan`) の遮断を延ばす `hell-defense-portscan-ban` も、同じ形で
//! `[portscan ban] SRC=203.0.113.5 SECONDS=604800 TIMES=2` のように書く。1 回目の遮断は nftables の規則が
//! 行い、カーネルのログ (`[nft portscan ban]`、`readers/firewall`) にも出る。
//!
//! `inet webscan` は登録した相手のパケットをカーネルのログに出さずに捨てるので、遮断は
//! ファイアウォールのリーダー (`kernel.log`) には現れない。遮断の記録はここからだけ読める。

use std::net::IpAddr;
use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

/// nginx が印を付けた要求
pub const KIND: &str = "webscan";
/// webscan-ban の登録の記録
pub const BAN_KIND: &str = "webscan_ban";
/// hell-defense-portscan-ban の、ポートの走査の遮断を延ばした記録
pub const PORTSCAN_BAN_KIND: &str = "portscan_ban";

/// `attrs` に入れる文字列の上限 (文字数)
const MAX_TEXT: usize = 1024;

static MARK: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^(\S+) (probe|trap|bad|waf|attack|notfound) (\d{3}) (\d+) "(.*)"$"#).unwrap()
});

static BAN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\[(webscan|portscan) (ban|net|restore|skip|watch|start|error)\] ?(.*)$").unwrap()
});

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "class",
        ty: FieldType::String,
        description: "印: probe (無いものを探すパス) / trap (そのサーバーに無い機器やアプリのパス) / bad (壊れた要求) / waf (ModSecurity が止めた) / attack (ModSecurity が重大な攻撃として止めた) / notfound (ほかのどれにも当たらない 404)",
    },
    FieldSpec {
        name: "status",
        ty: FieldType::Number,
        description: "HTTP の応答コード",
    },
    FieldSpec {
        name: "method",
        ty: FieldType::String,
        description: "HTTP メソッド",
    },
    FieldSpec {
        name: "path",
        ty: FieldType::String,
        description: "要求されたパス (クエリ文字列を含む。notfound には無い)",
    },
];

const BAN_FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "class",
        ty: FieldType::String,
        description: "登録のきっかけになった印 (probe / trap / bad / waf / attack / notfound)",
    },
    FieldSpec {
        name: "hits",
        ty: FieldType::Number,
        description: "登録か watch までに数えた回数。rule が probe_slow、notfound、notfound_slow、net_slow なら、違うパスの数",
    },
    FieldSpec {
        name: "rule",
        ty: FieldType::String,
        description: "数えた規則 (probe_slow / bad_slow / notfound / notfound_slow / net_slow)。印ごとの短い時間の規則なら無し。書くのは hell-audit の role だけ",
    },
    FieldSpec {
        name: "window",
        ty: FieldType::Number,
        description: "rule が数えた時間の秒数",
    },
    FieldSpec {
        name: "also",
        ty: FieldType::String,
        description: "watch の送信元に、ほかの印も付いているか (yes / no)",
    },
    FieldSpec {
        name: "prefix",
        ty: FieldType::Number,
        description:
            "まとめて登録した範囲の長さ (IPv4 の /24、IPv6 の /64)。1 つのアドレスなら無し",
    },
    FieldSpec {
        name: "sources",
        ty: FieldType::Number,
        description: "/24 ごと登録したとき、その /24 で登録された送信元の数",
    },
    FieldSpec {
        name: "remaining",
        ty: FieldType::Number,
        description: "起動し直して登録を戻したとき、遮断の残りの秒数",
    },
    FieldSpec {
        name: "seconds",
        ty: FieldType::Number,
        description: "遮断の長さの秒数。書くのは hell-audit の role だけ",
    },
    FieldSpec {
        name: "times",
        ty: FieldType::Number,
        description: "続けて何回目の遮断か。書くのは hell-audit の role だけ",
    },
    FieldSpec {
        name: "reason",
        ty: FieldType::String,
        description: "登録しなかった理由 (tailnet / private / allow)",
    },
    FieldSpec {
        name: "message",
        ty: FieldType::String,
        description: "起動・失敗のときの本文",
    },
];

/// `webscan.log` (nginx が印を付けた要求)
#[derive(Debug, Default, Clone, Copy)]
pub struct WebscanParser;

impl Parser for WebscanParser {
    fn id(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["webscan"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let caps = MARK
            .captures(rec.env.msg.trim())
            .ok_or_else(|| ParseError::new("webscan の形でない"))?;
        let src: IpAddr = caps[1]
            .parse()
            .map_err(|_| ParseError::new("送信元が IP アドレスでない"))?;
        let class = &caps[2];
        let status: u16 = caps[3].parse().unwrap();
        let port: u16 = caps[4]
            .parse()
            .map_err(|_| ParseError::new("ポート番号でない"))?;
        let request = unescape_json(&caps[5]);
        let (method, path) = request.split_once(' ').unwrap_or((request.as_str(), ""));

        let mut ev = LogEvent::from_record(rec, KIND);
        ev.action = Some(class.to_owned());
        ev.severity = match class {
            "attack" => Severity::Alert,
            "waf" => Severity::Warn,
            "probe" | "trap" => Severity::Notice,
            _ => Severity::Info,
        };
        ev.src_ip = Some(src);
        ev.dst_port = Some(port);
        ev.proto = Some("tcp".to_owned());
        ev.attr("class", class).attr("status", status);
        if !method.trim().is_empty() {
            ev.attr("method", clip(method.trim()));
        }
        if !path.trim().is_empty() {
            ev.attr("path", clip(path.trim()));
        }
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// `webscan-ban.log` と、hell-audit の role の `hell-defense-webscan-ban.log` (遮断の登録)
#[derive(Debug, Default, Clone, Copy)]
pub struct WebscanBanParser;

impl Parser for WebscanBanParser {
    fn id(&self) -> &'static str {
        BAN_KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["webscan-ban", "hell-defense-webscan-ban"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        parse_ban(rec, BAN_KIND, "webscan")
    }

    fn fields(&self) -> &'static [FieldSpec] {
        BAN_FIELDS
    }
}

/// hell-audit の role の `hell-defense-portscan-ban.log` (ポートの走査の遮断を延ばした記録)
#[derive(Debug, Default, Clone, Copy)]
pub struct PortscanBanParser;

impl Parser for PortscanBanParser {
    fn id(&self) -> &'static str {
        PORTSCAN_BAN_KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["hell-defense-portscan-ban"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        parse_ban(rec, PORTSCAN_BAN_KIND, "portscan")
    }

    fn fields(&self) -> &'static [FieldSpec] {
        BAN_FIELDS
    }
}

/// `[<name> ban] …` の行。webscan と portscan で同じ形
fn parse_ban(rec: &Record<'_>, kind: &str, name: &str) -> Result<Vec<LogEvent>, ParseError> {
    let msg = rec.env.msg.trim();
    let mut ev = LogEvent::from_record(rec, kind);
    let Some(caps) = BAN.captures(msg).filter(|caps| &caps[1] == name) else {
        // `[webscan …]` の形でない行は、止まったときに Python が書いたもの (journalctl exited など)
        ev.action = Some("error".to_owned());
        ev.severity = Severity::Warn;
        ev.attr("message", clip(msg));
        return Ok(vec![ev]);
    };
    let (what, rest) = (&caps[2], caps.get(3).map_or("", |m| m.as_str()));
    let kv = |key: &str| {
        rest.split_ascii_whitespace()
            .find_map(|t| t.strip_prefix(key)?.strip_prefix('='))
    };
    let number = |key: &str| kv(key).and_then(|v| v.parse::<u64>().ok());

    let (action, severity) = match what {
        "ban" => ("ban", Severity::Notice),
        "net" => ("ban_net", Severity::Notice),
        "restore" => ("restore", Severity::Info),
        "skip" => ("skip", Severity::Info),
        "watch" => ("watch", Severity::Info),
        "start" => ("start", Severity::Info),
        _ => ("error", Severity::Warn),
    };
    ev.action = Some(action.to_owned());
    ev.severity = severity;

    match what {
        "start" | "error" => {
            ev.attr("message", clip(rest));
        }
        _ => {
            let src = kv("SRC").ok_or_else(|| ParseError::new("SRC がない"))?;
            let (addr, prefix) = match src.split_once('/') {
                Some((a, p)) => (
                    a,
                    Some(
                        p.parse::<u8>()
                            .map_err(|_| ParseError::new("SRC の範囲が数でない"))?,
                    ),
                ),
                None => (src, None),
            };
            ev.src_ip = Some(
                addr.parse()
                    .map_err(|_| ParseError::new("SRC が IP アドレスでない"))?,
            );
            if let Some(p) = prefix {
                ev.attr("prefix", p);
            }
            if let Some(c) = kv("CLASS") {
                ev.attr("class", clip(c));
            }
            if let Some(n) = number("HITS").or_else(|| number("COUNT")) {
                ev.attr("hits", n);
            }
            if let Some(r) = kv("RULE") {
                ev.attr("rule", clip(r));
            }
            if let Some(n) = number("WINDOW") {
                ev.attr("window", n);
            }
            if let Some(a) = kv("ALSO") {
                ev.attr("also", clip(a));
            }
            if let Some(n) = number("SOURCES") {
                ev.attr("sources", n);
            }
            if let Some(n) = number("REMAINING") {
                ev.attr("remaining", n);
            }
            if let Some(n) = number("SECONDS") {
                ev.attr("seconds", n);
            }
            if let Some(n) = number("TIMES") {
                ev.attr("times", n);
            }
            if let Some(r) = kv("REASON") {
                ev.attr("reason", clip(r));
            }
        }
    }
    Ok(vec![ev])
}

/// nginx の `escape=json` で書かれた文字列を戻す。戻せなければそのまま使う
fn unescape_json(s: &str) -> String {
    serde_json::from_str::<String>(&format!("\"{s}\"")).unwrap_or_else(|_| s.to_owned())
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}
