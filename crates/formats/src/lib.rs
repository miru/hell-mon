//! 定義ファイル (TOML) で書いたログの形式を読むリーダー。
//!
//! Rust を書かずに新しい形式を足すためのもの。1 つの定義は 3 段で 1 行を読む:
//!
//! 1. **取り出す** (`[extract]`) — 行を「項目名と値」の並びにする。`kv` (`key=value`)、
//!    `regex` (名前つきキャプチャ)、`json` のどれか
//! 2. **種類を選ぶ** (`[[variant]]`) — 取り出した項目の値で分ける。FortiGate のように、行の
//!    種類 (`type`、`subtype`) で中身が変わる形式のため。上から見て最初に合ったものを使う
//! 3. **対応づける** — 項目を [`LogEvent`] の共通項目と `attrs` に入れる
//!
//! 定義の書き方はリポジトリの `formats/README.md`、組み込みの定義は `formats/*.toml`。

mod definition;
mod extract;

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::path::Path;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity, MASK};
use regex::Regex;
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use definition::{AttrType, Definition, Input, Method, Pick, Unmatched};
use extract::{Field, Fields};

/// 組み込みの定義 (`formats/*.toml`)。名前と中身
const BUILTIN: &[(&str, &str)] = &[
    (
        "fortigate.toml",
        include_str!("../../../formats/fortigate.toml"),
    ),
    (
        "arista-eos.toml",
        include_str!("../../../formats/arista-eos.toml"),
    ),
];

/// 1 つの定義ファイルの大きさの上限
const MAX_DEFINITION_BYTES: u64 = 1024 * 1024;

/// 定義ファイルの誤り。どのファイルの何が悪いかを伝える
#[derive(Debug, Error)]
#[error("定義 {origin}: {reason}")]
pub struct DefinitionError {
    pub origin: String,
    pub reason: String,
}

/// 定義ファイルから作ったパーサー
pub struct DefinedParser {
    id: &'static str,
    version: &'static str,
    programs: &'static [&'static str],
    fields: &'static [FieldSpec],
    input: Input,
    extractor: Extractor,
    epoch_field: Option<String>,
    unmatched: Unmatched,
    secrets: Vec<String>,
    attrs: Vec<AttrDecl>,
    variants: Vec<CompiledVariant>,
}

enum Extractor {
    Kv,
    Json,
    Regex(Regex),
}

struct AttrDecl {
    name: String,
    from: String,
    ty: AttrType,
}

struct CompiledVariant {
    when: Vec<(String, Vec<String>)>,
    pattern: Option<(String, Regex)>,
    skip: bool,
    action: Option<Pick>,
    severity: Option<Pick>,
    host: Option<String>,
    src_ip: Option<String>,
    src_port: Option<String>,
    dst_ip: Option<String>,
    dst_port: Option<String>,
    proto: Option<String>,
    /// `attrs` の中の位置
    attrs: Vec<usize>,
}

/// 組み込みの定義をすべて読む。組み込みの定義が壊れていれば panic する (テストで確かめてある)
pub fn builtin() -> Vec<DefinedParser> {
    BUILTIN
        .iter()
        .map(|(name, text)| {
            DefinedParser::from_toml(text, &format!("組み込みの {name}"))
                .unwrap_or_else(|e| panic!("{e}"))
        })
        .collect()
}

/// フォルダの `*.toml` を名前順に読む。1 つでも誤りがあれば、そこで止める
pub fn load_dir(dir: &Path) -> Result<Vec<DefinedParser>, DefinitionError> {
    let err = |reason: String| DefinitionError {
        origin: dir.display().to_string(),
        reason,
    };
    let mut files: Vec<_> = std::fs::read_dir(dir)
        .map_err(|e| err(format!("フォルダを読めない: {e}")))?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|ext| ext == "toml") && p.is_file())
        .collect();
    files.sort();
    files.iter().map(|p| load_file(p)).collect()
}

/// 1 つの定義ファイルを読む
pub fn load_file(path: &Path) -> Result<DefinedParser, DefinitionError> {
    let origin = path.display().to_string();
    let err = |reason: String| DefinitionError {
        origin: origin.clone(),
        reason,
    };
    let size = std::fs::metadata(path)
        .map_err(|e| err(format!("読めない: {e}")))?
        .len();
    if size > MAX_DEFINITION_BYTES {
        return Err(err(format!("大きすぎる ({size} バイト)")));
    }
    let text = std::fs::read_to_string(path).map_err(|e| err(format!("読めない: {e}")))?;
    DefinedParser::from_toml(&text, &origin)
}

/// 実行中ずっと使う文字列にする。定義は起動のときに 1 回読むだけなので、解放しなくてよい
fn leak(s: &str) -> &'static str {
    Box::leak(s.to_owned().into_boxed_str())
}

fn is_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

impl DefinedParser {
    /// 定義の文字列からパーサーを作る。`origin` は誤りを伝えるときの名前 (ファイル名など)
    pub fn from_toml(text: &str, origin: &str) -> Result<Self, DefinitionError> {
        let err = |reason: String| DefinitionError {
            origin: origin.to_owned(),
            reason,
        };
        let def: Definition = toml::from_str(text).map_err(|e| err(e.to_string()))?;

        if !is_name(&def.id) {
            return Err(err("id は英小文字、数字、- と _ で 64 文字まで".to_owned()));
        }
        let regex = |pattern: &str, place: &str| {
            Regex::new(pattern).map_err(|e| err(format!("{place} の正規表現: {e}")))
        };
        let extractor = match (def.extract.method, &def.extract.pattern) {
            (Method::Kv, None) => Extractor::Kv,
            (Method::Json, None) => Extractor::Json,
            (Method::Regex, Some(p)) => Extractor::Regex(regex(p, "[extract] pattern")?),
            (Method::Regex, None) => {
                return Err(err(
                    "[extract] method = \"regex\" には pattern が要る".to_owned()
                ))
            }
            (_, Some(_)) => {
                return Err(err(
                    "[extract] pattern は method = \"regex\" のときだけ".to_owned()
                ))
            }
        };

        // attrs に入れる項目。[attr.<名前>] で宣言したものに、variant が名前だけ挙げたものを足す
        let mut attrs: Vec<AttrDecl> = Vec::new();
        let mut specs: Vec<FieldSpec> = Vec::new();
        let mut declare = |name: &str, from: Option<&str>, ty: AttrType, description: &str| {
            attrs.push(AttrDecl {
                name: name.to_owned(),
                from: from.unwrap_or(name).to_owned(),
                ty,
            });
            specs.push(FieldSpec {
                name: leak(name),
                ty: ty.into(),
                description: leak(description),
            });
        };
        for (name, a) in &def.attr {
            if name.is_empty() || name.len() > 64 {
                return Err(err(format!("[attr.{name}]: 名前は 1 から 64 文字")));
            }
            declare(name, a.from.as_deref(), a.ty, &a.description);
        }
        let mut seen: BTreeSet<&str> = def.attr.keys().map(String::as_str).collect();
        for v in &def.variants {
            for name in &v.attrs {
                if seen.insert(name) {
                    declare(name, None, AttrType::String, "");
                }
            }
        }

        if def.variants.is_empty() {
            return Err(err("[[variant]] が 1 つも無い".to_owned()));
        }
        let mut variants = Vec::new();
        for (i, v) in def.variants.iter().enumerate() {
            let place = match &v.name {
                Some(name) => format!("variant \"{name}\""),
                None => format!("{} 番目の variant", i + 1),
            };
            for (what, pick) in [("action", &v.action), ("severity", &v.severity)] {
                if let Some(pick) = pick {
                    pick.check()
                        .map_err(|e| err(format!("{place} の {what}: {e}")))?;
                }
            }
            if let Some(pick) = &v.severity {
                for value in pick.outputs() {
                    if severity(value).is_none() {
                        return Err(err(format!(
                            "{place} の severity: \"{value}\" は使えない (info / notice / warn / alert)"
                        )));
                    }
                }
            }
            let pattern = match &v.pattern {
                Some(p) => Some((
                    p.field.clone(),
                    regex(&p.regex, &format!("{place} の pattern"))?,
                )),
                None => None,
            };
            variants.push(CompiledVariant {
                when: v
                    .when
                    .iter()
                    .map(|(k, vals)| (k.clone(), vals.clone().into_vec()))
                    .collect(),
                pattern,
                skip: v.skip,
                action: v.action.clone(),
                severity: v.severity.clone(),
                host: v.host.clone(),
                src_ip: v.src_ip.clone(),
                src_port: v.src_port.clone(),
                dst_ip: v.dst_ip.clone(),
                dst_port: v.dst_port.clone(),
                proto: v.proto.clone(),
                attrs: v
                    .attrs
                    .iter()
                    .map(|name| attrs.iter().position(|a| &a.name == name).unwrap())
                    .collect(),
            });
        }

        let programs: Vec<&'static str> = def.programs.iter().map(|p| leak(p)).collect();
        Ok(DefinedParser {
            id: leak(&def.id),
            version: leak(&def.version),
            programs: Box::leak(programs.into_boxed_slice()),
            fields: Box::leak(specs.into_boxed_slice()),
            input: def.input,
            extractor,
            epoch_field: def.time.and_then(|t| t.epoch),
            unmatched: def.unmatched,
            secrets: def.secrets,
            attrs,
            variants,
        })
    }

    fn unmatched(&self, reason: &str) -> Result<Vec<LogEvent>, ParseError> {
        match self.unmatched {
            Unmatched::Skip => Ok(Vec::new()),
            Unmatched::Error => Err(ParseError::new(reason)),
        }
    }
}

impl Parser for DefinedParser {
    fn id(&self) -> &'static str {
        self.id
    }

    fn version(&self) -> &'static str {
        self.version
    }

    fn programs(&self) -> &'static [&'static str] {
        self.programs
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let text = match self.input {
            Input::Body => rec.body(),
            Input::Message => rec.env.msg,
        };
        // 項目の位置は生の行の中の位置で覚える (秘密の項目を生の行でも隠すため)
        let base = (text.as_ptr() as usize).wrapping_sub(rec.raw.as_ptr() as usize);
        let base = (base <= rec.raw.len()).then_some(base);

        let extracted = match &self.extractor {
            Extractor::Kv => extract::kv(text, base),
            Extractor::Json => extract::json(text)?,
            Extractor::Regex(re) => match extract::regex(re, text, base) {
                Some(fields) => fields,
                None => return self.unmatched("形式に合わない"),
            },
        };
        if extracted.is_empty() {
            return self.unmatched("項目が 1 つも無い");
        }
        let mut fields = Fields::new(extracted);

        let Some(variant) = self.variants.iter().find(|v| v.select(&mut fields)) else {
            return self.unmatched("どの variant にも合わない");
        };
        if variant.skip {
            return Ok(Vec::new());
        }

        let mut ev = LogEvent::from_record(rec, self.id);
        if let Some(ts) = self
            .epoch_field
            .as_deref()
            .and_then(|f| fields.get(f))
            .and_then(epoch)
        {
            ev.ts = ts;
        }
        if let Some(host) = variant.host.as_deref().and_then(|f| fields.get(f)) {
            if !host.is_empty() {
                ev.host = Some(host.to_owned());
            }
        }
        ev.action = variant
            .action
            .as_ref()
            .and_then(|p| p.resolve(&fields))
            .map(|(value, mapped)| if mapped { value } else { tidy(&value) })
            .filter(|v| !v.is_empty());
        if let Some(sev) = variant
            .severity
            .as_ref()
            .and_then(|p| p.resolve(&fields))
            .and_then(|(value, _)| severity(&value))
        {
            ev.severity = sev;
        }
        let get = |name: &Option<String>| name.as_deref().and_then(|f| fields.get(f));
        ev.src_ip = get(&variant.src_ip).and_then(|v| v.parse::<IpAddr>().ok());
        ev.dst_ip = get(&variant.dst_ip).and_then(|v| v.parse::<IpAddr>().ok());
        ev.src_port = get(&variant.src_port).and_then(|v| v.parse().ok());
        ev.dst_port = get(&variant.dst_port).and_then(|v| v.parse().ok());
        ev.proto = get(&variant.proto).map(proto).filter(|p| !p.is_empty());

        for &i in &variant.attrs {
            let decl = &self.attrs[i];
            let Some(value) = fields.get(&decl.from).filter(|v| !v.is_empty()) else {
                continue;
            };
            let value = if self.secrets.contains(&decl.from) {
                Value::from(MASK)
            } else {
                decl.ty.convert(value)
            };
            ev.attrs.insert(decl.name.clone(), value);
        }

        if !self.secrets.is_empty() {
            ev.raw = mask_secrets(rec.raw, &fields, &self.secrets);
        }
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        self.fields
    }
}

impl CompiledVariant {
    /// この行がこの variant に合うか。`pattern` があれば、そのキャプチャを項目に足す
    fn select(&self, fields: &mut Fields<'_>) -> bool {
        let when = self.when.iter().all(|(name, wanted)| {
            fields
                .get(name)
                .is_some_and(|v| wanted.iter().any(|w| w == v))
        });
        if !when {
            return false;
        }
        let Some((field, re)) = &self.pattern else {
            return true;
        };
        let Some(text) = fields.get_source(field) else {
            return false;
        };
        let Some(caps) = re.captures(text.value) else {
            return false;
        };
        let captured: Vec<Field<'_>> = re
            .capture_names()
            .flatten()
            .filter_map(|name| {
                let m = caps.name(name)?;
                Some(Field {
                    name: name.to_owned().into(),
                    value: &text.value[m.range()],
                    owned: None,
                    span: text
                        .span
                        .as_ref()
                        .map(|s| s.start + m.start()..s.start + m.end()),
                })
            })
            .collect();
        fields.extra = captured;
        true
    }
}

impl Pick {
    fn check(&self) -> Result<(), &'static str> {
        match (&self.value, &self.field) {
            (Some(_), None) if self.map.is_empty() && self.default.is_none() => Ok(()),
            (Some(_), None) => Err("value と一緒に map や default は書けない"),
            (None, Some(_)) => Ok(()),
            _ => Err("value か field のどちらか 1 つを書く"),
        }
    }

    /// 定義に書いてある出力の値 (行から来る値は含まない)
    fn outputs(&self) -> impl Iterator<Item = &str> {
        self.value
            .iter()
            .chain(self.map.values())
            .chain(self.default.iter())
            .map(String::as_str)
    }

    /// 値と、それが定義に書いた値か (行の値そのままなら false)
    fn resolve(&self, fields: &Fields<'_>) -> Option<(String, bool)> {
        if let Some(value) = &self.value {
            return Some((value.clone(), true));
        }
        let raw = fields.get(self.field.as_deref()?);
        match raw.and_then(|v| self.map.get(v)) {
            Some(mapped) => Some((mapped.clone(), true)),
            None => match (&self.default, raw) {
                (Some(default), _) => Some((default.clone(), true)),
                (None, Some(v)) => Some((v.to_owned(), false)),
                (None, None) => None,
            },
        }
    }
}

impl AttrType {
    fn convert(self, value: &str) -> Value {
        match self {
            AttrType::Number | AttrType::Port => value
                .parse::<i64>()
                .map(Value::from)
                .or_else(|_| value.parse::<f64>().map(Value::from))
                .unwrap_or_else(|_| Value::from(value)),
            AttrType::Bool => match value.to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" | "on" => Value::Bool(true),
                "false" | "no" | "0" | "off" => Value::Bool(false),
                _ => Value::from(value),
            },
            AttrType::String | AttrType::Ip => Value::from(value),
        }
    }
}

impl From<AttrType> for FieldType {
    fn from(ty: AttrType) -> Self {
        match ty {
            AttrType::String => FieldType::String,
            AttrType::Number => FieldType::Number,
            AttrType::Bool => FieldType::Bool,
            AttrType::Ip => FieldType::Ip,
            AttrType::Port => FieldType::Port,
        }
    }
}

fn severity(value: &str) -> Option<Severity> {
    Some(match value {
        "info" => Severity::Info,
        "notice" => Severity::Notice,
        "warn" => Severity::Warn,
        "alert" => Severity::Alert,
        _ => return None,
    })
}

/// 行から来た値を action に使える形にする: 小文字、空白は `_`、長さは 32 文字まで
fn tidy(value: &str) -> String {
    value
        .trim()
        .chars()
        .take(32)
        .map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
            '-' | '.' => c,
            _ => '_',
        })
        .collect()
}

/// プロトコル。番号 (IANA の Protocol Numbers) で書かれていれば名前にする
fn proto(value: &str) -> String {
    match value.trim() {
        "1" => "icmp".to_owned(),
        "6" => "tcp".to_owned(),
        "17" => "udp".to_owned(),
        "41" => "ipv6".to_owned(),
        "47" => "gre".to_owned(),
        "50" => "esp".to_owned(),
        "58" => "icmpv6".to_owned(),
        other => tidy(other),
    }
}

/// エポックからの時刻。桁数で秒、ミリ秒、マイクロ秒、ナノ秒を見分ける
fn epoch(value: &str) -> Option<OffsetDateTime> {
    if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: i128 = value.parse().ok()?;
    let nanos = match value.len() {
        0..=11 => n.checked_mul(1_000_000_000)?,
        12..=14 => n.checked_mul(1_000_000)?,
        15..=17 => n.checked_mul(1_000)?,
        _ => n,
    };
    OffsetDateTime::from_unix_timestamp_nanos(nanos).ok()
}

/// 秘密と宣言した項目の値を、生の行でも [`MASK`] にする
fn mask_secrets(raw: &str, fields: &Fields<'_>, secrets: &[String]) -> String {
    let mut spans = Vec::new();
    let mut loose: BTreeSet<&str> = BTreeSet::new();
    for f in fields.iter() {
        if f.value.is_empty() || !secrets.iter().any(|s| s == f.name.as_ref()) {
            continue;
        }
        match &f.span {
            Some(span) => spans.push(span.clone()),
            // 位置が分からない (JSON の値など) ときは、同じ文字列をすべて隠す
            None => {
                loose.insert(f.value);
            }
        }
    }
    spans.sort_by_key(|s| std::cmp::Reverse(s.start));
    let mut out = raw.to_owned();
    for span in spans {
        if out.is_char_boundary(span.start) && out.is_char_boundary(span.end) {
            out.replace_range(span, MASK);
        }
    }
    for value in loose {
        out = out.replace(value, MASK);
        // JSON の中ではエスケープされた形で現れる
        let quoted = serde_json::to_string(value).unwrap_or_default();
        let inner = quoted.trim_matches('"');
        if inner != value {
            out = out.replace(inner, MASK);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hell_mon_core::{Outcome, ParserSet};

    fn events(def: &str, format: Option<&str>, line: &str) -> Result<Vec<LogEvent>, String> {
        let parser = DefinedParser::from_toml(def, "test").map_err(|e| e.to_string())?;
        let set = ParserSet::new().with(parser);
        let rec = Record::parse(line, "src", Some("mac"))
            .unwrap()
            .with_format(format);
        match set.process(&rec) {
            Outcome::Events(events) => Ok(events),
            Outcome::Unmatched => Err("unmatched".to_owned()),
            Outcome::Error { error, .. } => Err(error.to_string()),
        }
    }

    const KV: &str = r#"
id = "demo"
secrets = ["passwd"]
[extract]
method = "kv"
[time]
epoch = "eventtime"
[attr.bytes]
from = "sentbyte"
type = "number"
description = "送ったバイト数"
[[variant]]
when = { type = "traffic", subtype = ["forward", "local"] }
action = { field = "action", map = { deny = "drop" }, default = "allow" }
severity = { field = "action", map = { deny = "notice" } }
host = "devname"
src_ip = "srcip"
src_port = "srcport"
dst_ip = "dstip"
dst_port = "dstport"
proto = "proto"
attrs = ["bytes", "service", "passwd"]
[[variant]]
when = { type = "noise" }
skip = true
[[variant]]
action = { field = "action" }
attrs = ["type"]
"#;

    #[test]
    fn kv_variant_maps_common_fields() {
        let line = "2026-12-04T05:00:00+09:00 local7.notice date=2026-12-04 time=05:00:00 \
                    devname=\"fg 1\" eventtime=1796328000123456789 type=\"traffic\" \
                    subtype=\"forward\" srcip=203.0.113.5 srcport=51234 dstip=198.51.100.20 \
                    dstport=443 proto=6 action=\"deny\" service=\"HTTPS\" sentbyte=120 \
                    passwd=\"hunter2 x\"";
        let ev = &events(KV, Some("demo"), line).unwrap()[0];
        assert_eq!(ev.kind, "demo");
        assert_eq!(ev.ts.unix_timestamp_nanos(), 1_796_328_000_123_456_789);
        assert_eq!(ev.host.as_deref(), Some("fg 1"));
        assert_eq!(ev.action.as_deref(), Some("drop"));
        assert_eq!(ev.severity, Severity::Notice);
        assert_eq!(ev.src_ip, Some("203.0.113.5".parse().unwrap()));
        assert_eq!((ev.src_port, ev.dst_port), (Some(51234), Some(443)));
        assert_eq!(ev.proto.as_deref(), Some("tcp"));
        assert_eq!(ev.attrs["bytes"], 120);
        assert_eq!(ev.attrs["service"], "HTTPS");
        // 秘密と宣言した項目は、attrs でも生の行でも隠す
        assert_eq!(ev.attrs["passwd"], MASK);
        assert!(ev.raw.ends_with("passwd=\"***\""), "{}", ev.raw);
        assert!(!ev.raw.contains("hunter2"));
    }

    #[test]
    fn variants_are_tried_in_order() {
        let head = "2026-12-04T05:00:00+09:00 local7.info ";
        // skip の variant は、読めたが記録しない
        assert!(events(KV, Some("demo"), &format!("{head}type=noise"))
            .unwrap()
            .is_empty());
        // どれにも合わなければ、条件の無い variant が受ける。行の値はそのまま action になる
        let ev = &events(
            KV,
            Some("demo"),
            &format!("{head}type=event action=\"Log In\""),
        )
        .unwrap()[0];
        assert_eq!(ev.action.as_deref(), Some("log_in"));
        assert_eq!(ev.attrs["type"], "event");
        // 時刻の項目が無ければ、外枠の時刻
        assert_eq!(ev.ts.unix_timestamp(), 1_796_328_000);
        // 項目が 1 つも無い行は誤り
        assert!(events(KV, Some("demo"), &format!("{head}hello world")).is_err());
    }

    const RE: &str = r#"
id = "sw"
programs = ["Rib"]
input = "message"
unmatched = "skip"
[extract]
method = "regex"
pattern = '^%(?P<facility>[A-Z0-9_]+)-(?P<level>[0-7])-(?P<mnemonic>[A-Z0-9_]+): (?P<message>.*)$'
[[variant]]
when = { facility = "BGP" }
pattern = { field = "message", regex = 'neighbor (?P<neighbor>\S+)' }
action = { value = "bgp" }
severity = { field = "level", map = { "3" = "warn" }, default = "info" }
src_ip = "neighbor"
attrs = ["mnemonic"]
[[variant]]
action = { field = "mnemonic" }
"#;

    #[test]
    fn regex_with_second_pattern_and_program_match() {
        let line = "2026-12-04T05:00:00+09:00 local4.err Rib: %BGP-3-NOTIFICATION: received \
                    from neighbor 192.0.2.7 (AS 64500)";
        let ev = &events(RE, None, line).unwrap()[0];
        assert_eq!(ev.action.as_deref(), Some("bgp"));
        assert_eq!(ev.severity, Severity::Warn);
        assert_eq!(ev.src_ip, Some("192.0.2.7".parse().unwrap()));
        // 2 つ目の正規表現が合わない行は、次の variant に進む
        let line = "2026-12-04T05:00:00+09:00 local4.err Rib: %BGP-5-ADJCHANGE: peer up";
        let ev = &events(RE, None, line).unwrap()[0];
        assert_eq!(ev.action.as_deref(), Some("adjchange"));
        // 形式に合わない行は、unmatched = "skip" なので記録しない
        let line = "2026-12-04T05:00:00+09:00 local4.err Rib: plain text";
        assert!(events(RE, None, line).unwrap().is_empty());
        // プログラム名が違えば、このパーサーは扱わない
        let line = "2026-12-04T05:00:00+09:00 local4.err Other: %BGP-5-ADJCHANGE: peer up";
        assert_eq!(events(RE, None, line).unwrap_err(), "unmatched");
    }

    #[test]
    fn json_is_flattened_and_secrets_are_masked_by_value() {
        let def = r#"
id = "app"
secrets = ["user.token"]
[extract]
method = "json"
[[variant]]
action = { field = "event" }
src_ip = "client.ip"
attrs = ["user.name", "user.token", "ok"]
[attr.ok]
type = "bool"
"#;
        let line = "2026-12-04T05:00:00+09:00 local0.info app: {\"event\":\"login\",\
                    \"client\":{\"ip\":\"2001:db8::1\"},\"user\":{\"name\":\"miru\",\
                    \"token\":\"abc123\"},\"ok\":true}";
        let ev = &events(def, Some("app"), line).unwrap()[0];
        assert_eq!(ev.action.as_deref(), Some("login"));
        assert_eq!(ev.src_ip, Some("2001:db8::1".parse().unwrap()));
        assert_eq!(ev.attrs["user.name"], "miru");
        assert_eq!(ev.attrs["ok"], true);
        assert_eq!(ev.attrs["user.token"], MASK);
        assert!(!ev.raw.contains("abc123"));
        // JSON でない行は誤り
        let line = "2026-12-04T05:00:00+09:00 local0.info app: not json";
        assert!(events(def, Some("app"), line).is_err());
    }

    #[test]
    fn bad_definitions_are_rejected_with_a_reason() {
        let bad = |def: &str| DefinedParser::from_toml(def, "t").err().unwrap().reason;
        let base = "id = \"x\"\n[extract]\nmethod = \"kv\"\n";
        assert!(bad(base).contains("variant"));
        assert!(bad("id = \"X y\"\n[extract]\nmethod = \"kv\"\n[[variant]]\n").contains("id"));
        assert!(
            bad("id = \"x\"\n[extract]\nmethod = \"regex\"\n[[variant]]\n").contains("pattern")
        );
        assert!(
            bad("id = \"x\"\n[extract]\nmethod = \"regex\"\npattern = \"(\"\n[[variant]]\n")
                .contains("正規表現")
        );
        assert!(bad(&format!(
            "{base}[[variant]]\nseverity = {{ value = \"loud\" }}\n"
        ))
        .contains("severity"));
        assert!(bad(&format!(
            "{base}[[variant]]\naction = {{ value = \"a\", field = \"b\" }}\n"
        ))
        .contains("action"));
        // 知らないキーは書きまちがいとして断る
        assert!(bad(&format!("{base}[[variant]]\nsrcip = \"a\"\n")).contains("srcip"));
    }

    #[test]
    fn builtin_definitions_load() {
        let ids: Vec<_> = builtin().iter().map(|p| p.id()).collect();
        assert_eq!(ids, ["fortigate", "arista-eos"]);
    }

    #[test]
    fn epoch_units_are_told_apart_by_length() {
        let secs = |v: &str| epoch(v).map(|t| t.unix_timestamp());
        assert_eq!(secs("1510775056"), Some(1_510_775_056));
        assert_eq!(secs("1510775056123"), Some(1_510_775_056));
        assert_eq!(secs("1510775056123456"), Some(1_510_775_056));
        assert_eq!(secs("1510775056123456789"), Some(1_510_775_056));
        assert_eq!(secs("abc"), None);
        assert_eq!(secs(""), None);
    }
}
