//! ModSecurity (WAF) が Web サーバーのエラーログに書く行 (`nginx-error.log`、`apache-error.log`)。
//!
//! Apache の mod_security2 は Apache のエラーログの形で書く:
//!
//! ```text
//! [Fri Dec 05 10:00:00.123456 2026] [security2:error] [pid 1234:tid 1400] [client 203.0.113.5:51234] [client 203.0.113.5] ModSecurity: Access denied with code 403 (phase 2). … [file "…"] [line "94"] [id "949110"] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [severity "CRITICAL"] [hostname "www.example.com"] [uri "/index.php"] [unique_id "…"]
//! ```
//!
//! nginx の ModSecurity-nginx (libmodsecurity 3) は nginx のエラーログの形で書き、後ろに nginx の
//! `client:`、`server:`、`request:` が付く。重さは syslog と同じ数 (2 が CRITICAL) になる
//! (重さの無いルールも 0 になるので、0 は分からないものとして扱う):
//!
//! ```text
//! 2026/12/05 10:00:00 [error] 1234#1234: *56 [client 203.0.113.5] ModSecurity: Access denied with code 403 (phase 2). … [id "949110"] … [severity "2"] … [uri "/"] [unique_id "…"] [ref ""], client: 203.0.113.5, server: example.com, request: "GET / HTTP/1.1", host: "example.com"
//! ```
//!
//! 項目は `[名前 "値"]` の並び (ModSecurity v2 の Reference Manual の「Alerts」と同じ)。
//! `Access denied` (遮断した) と `Warning.` (検知だけ) を読み、エラーログのそれ以外の行は扱わない。
//! 値はすべて要求を送った側が書けるので、表示するときはエスケープする。

use std::net::IpAddr;
use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

pub const KIND: &str = "modsecurity";

/// `attrs` に入れる文字列の上限 (文字数)
const MAX_TEXT: usize = 512;

/// `[名前 "値"]`。値の中の `"` は `\"` と書かれる
static ITEM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\[([a-z_]+) "((?:[^"\\]|\\.)*)"\]"#).unwrap());

/// 送信元: Apache の `[client 203.0.113.5:51234]`、ModSecurity の `[client 203.0.113.5]`、
/// nginx の `, client: 203.0.113.5,`
static CLIENT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:\[client ([0-9A-Fa-f:.\[\]]+)\]|, client: ([0-9A-Fa-f:.]+),)").unwrap()
});

/// 遮断の状態コード: `Access denied with code 403 (phase 2)`
static DENIED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"ModSecurity: Access denied with (?:code (\d{3})|connection close|redirection[^(]*)(?: \(phase (\d)\))?").unwrap()
});

/// nginx が後ろに付ける要求行: `request: "GET / HTTP/1.1"`
static REQUEST: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#", request: "((?:[^"\\]|\\.)*)""#).unwrap());

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "server",
        ty: FieldType::String,
        description: "Web サーバー: nginx / apache",
    },
    FieldSpec {
        name: "rule_id",
        ty: FieldType::String,
        description: "当たったルールの id (OWASP CRS の 949110 など)",
    },
    FieldSpec {
        name: "msg",
        ty: FieldType::String,
        description: "ルールの説明",
    },
    FieldSpec {
        name: "rule_severity",
        ty: FieldType::String,
        description:
            "ルールの重さ: emergency / alert / critical / error / warning / notice / info / debug",
    },
    FieldSpec {
        name: "status",
        ty: FieldType::Number,
        description: "遮断したときに返した状態コード",
    },
    FieldSpec {
        name: "phase",
        ty: FieldType::Number,
        description: "遮断した段階 (1 は要求の見出し、2 は要求の本文、3 と 4 は応答)",
    },
    FieldSpec {
        name: "uri",
        ty: FieldType::String,
        description: "要求の URI",
    },
    FieldSpec {
        name: "hostname",
        ty: FieldType::String,
        description: "要求の Host",
    },
    FieldSpec {
        name: "request",
        ty: FieldType::String,
        description: "要求行 (nginx のときだけ)",
    },
    FieldSpec {
        name: "data",
        ty: FieldType::String,
        description: "ルールが当たった値 (logdata)",
    },
    FieldSpec {
        name: "tags",
        ty: FieldType::String,
        description: "ルールのタグ (attack-sqli など。空白区切り)",
    },
    FieldSpec {
        name: "unique_id",
        ty: FieldType::String,
        description: "要求の id。同じ要求で当たった複数のルールをまとめるのに使う",
    },
];

#[derive(Debug, Default, Clone, Copy)]
pub struct ModSecurityParser;

impl Parser for ModSecurityParser {
    fn id(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["nginx-error", "apache-error", "httpd-error"]
    }

    fn matches(&self, rec: &Record<'_>) -> bool {
        self.programs().contains(&rec.env.program) && rec.env.msg.contains("ModSecurity: ")
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let msg = rec.env.msg;
        let at = msg
            .find("ModSecurity: ")
            .ok_or_else(|| ParseError::new("ModSecurity の行でない"))?;
        let body = &msg[at..];

        let mut ev = LogEvent::from_record(rec, KIND);
        let server = if rec.env.program.starts_with("nginx") {
            "nginx"
        } else {
            "apache"
        };
        ev.attr("server", server);

        if let Some(c) = DENIED.captures(body) {
            ev.action = Some("block".to_owned());
            ev.severity = Severity::Notice;
            if let Some(code) = c.get(1).and_then(|m| m.as_str().parse::<u16>().ok()) {
                ev.attr("status", code);
            }
            if let Some(phase) = c.get(2).and_then(|m| m.as_str().parse::<u8>().ok()) {
                ev.attr("phase", phase);
            }
        } else if body.starts_with("ModSecurity: Warning.") {
            ev.action = Some("detect".to_owned());
            ev.severity = Severity::Info;
        } else {
            // 規則の読み込みの失敗などは、要求とは関係ないので扱わない
            return Ok(vec![]);
        }

        // 送信元は ModSecurity の手前 (Apache) か、後ろの nginx の項目にある
        let client = CLIENT
            .captures_iter(msg)
            .find_map(|c| c.get(1).or(c.get(2)).and_then(|m| parse_ip(m.as_str())));
        ev.src_ip = client;
        ev.proto = Some("tcp".to_owned());

        let mut tags = Vec::new();
        for c in ITEM.captures_iter(body) {
            let value = unescape(&c[2]);
            match &c[1] {
                "id" => {
                    ev.attr("rule_id", clip(&value));
                }
                "msg" => {
                    ev.attr("msg", clip(&value));
                }
                // libmodsecurity 3 は重さの無いルールも "0" と書くので、nginx の 0 は分からないとする
                "severity" if !(server == "nginx" && value == "0") => {
                    if let Some(s) = severity_name(&value) {
                        ev.attr("rule_severity", s);
                    }
                }
                "uri" => {
                    ev.attr("uri", clip(&value));
                }
                "hostname" => {
                    ev.attr("hostname", clip(&value));
                }
                "data" if !value.is_empty() => {
                    ev.attr("data", clip(&value));
                }
                "unique_id" => {
                    ev.attr("unique_id", clip(&value));
                }
                "tag" if tags.len() < 16 => tags.push(clip(&value)),
                _ => {}
            }
        }
        if !tags.is_empty() {
            ev.attr("tags", tags.join(" "));
        }
        if let Some(c) = REQUEST.captures(body) {
            ev.attr("request", clip(&unescape(&c[1])));
        }
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// `203.0.113.5`、`203.0.113.5:51234`、`[2001:db8::1]:51234`、`2001:db8::1`
fn parse_ip(s: &str) -> Option<IpAddr> {
    if let Ok(ip) = s.parse() {
        return Some(ip);
    }
    let s = s.trim_start_matches('[');
    let host = match s.split_once(']') {
        Some((host, _)) => host,
        None => s.rsplit_once(':').map_or(s, |(host, _)| host),
    };
    host.parse().ok()
}

/// 重さの名前。v3 は数で、v2 は名前で書く
fn severity_name(value: &str) -> Option<&'static str> {
    const NAMES: [&str; 8] = [
        "emergency",
        "alert",
        "critical",
        "error",
        "warning",
        "notice",
        "info",
        "debug",
    ];
    if let Ok(n) = value.parse::<usize>() {
        return NAMES.get(n).copied();
    }
    let lower = value.to_ascii_lowercase();
    NAMES.iter().copied().find(|n| *n == lower)
}

fn unescape(s: &str) -> String {
    s.replace("\\\"", "\"").replace("\\\\", "\\")
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}
