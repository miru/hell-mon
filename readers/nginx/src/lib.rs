//! nginx と Apache のアクセスログ (`nginx-access.log`、`apache-access.log`)。本文はどちらも
//! combined 形式 (Apache の `LogFormat "%h %l %u %t \"%r\" %>s %b \"%{Referer}i\" \"%{User-agent}i\""`):
//!
//! ```text
//! 192.0.2.10 - - [02/Dec/2026:10:00:00 +0900] "GET /wp-login.php HTTP/1.1" 404 162 "-" "Mozilla/5.0 …"
//! ```
//!
//! イベントの時刻は nginx が書いた時刻 (角かっこの中) を使う。外枠の時刻は rsyslog が
//! ファイルを読んだ時刻で、少し遅れる。nginx は値の中の `"` を `\x22` に置き換える。Apache
//! (mod_log_config) は `"` と `\` の前に `\` を置き、制御文字などを `\xhh` にする
//! (https://httpd.apache.org/docs/2.4/mod/mod_log_config.html の Format Notes)。どちらも
//! `\` に続く 1 文字を飛ばしながら引用符で区切れば読める。Apache の `\"` と `\\` は元に戻す。
//! Referer と User-Agent の無い common 形式も読む。

use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

pub const KIND: &str = "nginx_access";
pub const APACHE_KIND: &str = "apache_access";

/// `attrs` に入れる文字列の上限 (文字数)
const MAX_TEXT: usize = 1024;

/// Basic 認証の名前 (`$remote_user`、`%u`) は、確かめる前のものも出て、空白や角かっこを含み得る。
/// 中の `"` は必ず逃がされるので、名前の終わりは「`[時刻] "`」で見つかる
static LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(\S+) \S+ (.*?) \[([^\[\]]+)\] "((?:[^"\\]|\\.)*)" (\d{3}) (\d+|-)(?: "((?:[^"\\]|\\.)*)" "((?:[^"\\]|\\.)*)")?"#,
    )
    .unwrap()
});

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "method",
        ty: FieldType::String,
        description: "HTTP メソッド",
    },
    FieldSpec {
        name: "path",
        ty: FieldType::String,
        description: "要求されたパス (クエリ文字列を含む)",
    },
    FieldSpec {
        name: "http_version",
        ty: FieldType::String,
        description: "HTTP のバージョン (HTTP/1.1 など)",
    },
    FieldSpec {
        name: "request",
        ty: FieldType::String,
        description: "メソッドとパスに分けられなかった要求行",
    },
    FieldSpec {
        name: "status",
        ty: FieldType::Number,
        description: "応答の状態コード",
    },
    FieldSpec {
        name: "bytes",
        ty: FieldType::Number,
        description: "応答本体のバイト数",
    },
    FieldSpec {
        name: "referer",
        ty: FieldType::String,
        description: "Referer",
    },
    FieldSpec {
        name: "user_agent",
        ty: FieldType::String,
        description: "User-Agent",
    },
    FieldSpec {
        name: "remote_user",
        ty: FieldType::String,
        description: "Basic 認証のユーザー名",
    },
];

#[derive(Debug, Default, Clone, Copy)]
pub struct NginxAccessParser;

impl Parser for NginxAccessParser {
    fn id(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["nginx-access"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        parse_access(rec, KIND, false)
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// Apache (httpd) のアクセスログ。転送するときのタグは `apache-access` (Ubuntu の apache2 でも
/// RHEL の httpd でも同じにする) か `httpd-access`
#[derive(Debug, Default, Clone, Copy)]
pub struct ApacheAccessParser;

impl Parser for ApacheAccessParser {
    fn id(&self) -> &'static str {
        APACHE_KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["apache-access", "httpd-access"]
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        parse_access(rec, APACHE_KIND, true)
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// combined 形式の 1 行。`apache` なら `\"` と `\\` を元に戻す
fn parse_access(rec: &Record<'_>, kind: &str, apache: bool) -> Result<Vec<LogEvent>, ParseError> {
    {
        let c = LINE
            .captures(rec.env.msg)
            .ok_or_else(|| ParseError::new("combined 形式でない"))?;
        let text = |s: &str| if apache { unescape(s) } else { s.to_owned() };

        let mut ev = LogEvent::from_record(rec, kind);
        ev.src_ip = Some(
            c[1].parse()
                .map_err(|_| ParseError::new("接続元が IP アドレスでない"))?,
        );
        ev.ts = OffsetDateTime::parse(
            &c[3],
            format_description!(
                "[day]/[month repr:short]/[year]:[hour]:[minute]:[second] [offset_hour sign:mandatory][offset_minute]"
            ),
        )
        .map_err(|_| ParseError::new("時刻が読めない"))?
        .to_offset(UtcOffset::UTC);
        ev.proto = Some("tcp".to_owned());
        ev.action = Some("request".to_owned());

        let status: u16 = c[5].parse().expect("3 桁の数字");
        ev.severity = match status {
            500..=599 => Severity::Warn,
            401 | 403 => Severity::Notice,
            _ => Severity::Info,
        };
        ev.attr("status", status);
        if let Ok(bytes) = c[6].parse::<u64>() {
            ev.attr("bytes", bytes);
        }

        // 要求行は「メソッド パス バージョン」。TLS を平文のポートに送ったものなどはそのまま残す
        let request = &text(&c[4]);
        let mut parts = request.splitn(3, ' ');
        match (parts.next(), parts.next(), parts.next()) {
            (Some(method), Some(path), Some(version))
                if is_method(method) && version.starts_with("HTTP/") =>
            {
                ev.attr("method", method)
                    .attr("path", clip(path))
                    .attr("http_version", clip(version));
            }
            _ if !request.is_empty() => {
                ev.attr("request", clip(request));
            }
            _ => {}
        }

        if !matches!(&c[2], "-" | "") {
            ev.attr("remote_user", clip(&text(&c[2])));
        }
        for (name, group) in [("referer", 7), ("user_agent", 8)] {
            if let Some(v) = c.get(group).map(|m| m.as_str()).filter(|v| *v != "-") {
                ev.attr(name, clip(&text(v)));
            }
        }
        Ok(vec![ev])
    }
}

/// Apache が `\` を前に置いた `"` と `\` を元に戻す。`\xhh` などほかの書き方はそのまま残す
fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(next @ ('"' | '\\')) => out.push(next),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// nginx が要求行として受け付けるメソッド名は大文字と `_` だけ。`PROPFIND` や
/// `SSTP_DUPLEX_POST` のように長いものも来る
fn is_method(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}
