//! 絞り込みの式。`action:drop AND dst_port:22` のような文字列を読み、SQL の条件にする。
//!
//! REST API の `filter` と、MCP のツールの `filter` が同じ式を使う。書き方は [`SYNTAX`]。
//!
//! 値はすべてバインドして渡し、SQL の文字列には混ぜない。どの条件も真か偽のどちらかになる
//! ように書いてあるので (値が無い行は「等しくない」側)、`NOT` や `!` で反転しても、
//! 事前集計の表と `events` で結果が食い違わない。

use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use sqlx::{QueryBuilder, Sqlite};

use crate::geo::Place;
use crate::query::{attr_name, Invalid};

macro_rules! invalid {
    ($($arg:tt)*) => {
        return Err(anyhow::Error::new(Invalid(format!($($arg)*))))
    };
}

/// 式の書き方。OpenAPI の説明と、MCP の `hellmon://filter-syntax` にそのまま出す。
pub const SYNTAX: &str = "\
絞り込みの式は「項目:値」を AND / OR / NOT とかっこでつないで書く。

- `action:drop` — 等しい
- `action:!drop` — 等しくない (値が無い行も含む)
- `dst_port:>=1024`、`dst_port:<1024` — 数の大小 (`>` `>=` `<` `<=`)
- `src_ip:203.0.113.*` — 前方一致 (値の末尾に `*`)
- `raw:\"Failed password\"` — 生の行に含まれる文字列
- `attr.status:404`、`attr.user:root` — リーダーごとの項目 (`/sources` の `fields`)
- `country:CN`、`country:!JP` — 送信元の国 (ISO 3166-1 の 2 文字)。`city:Amsterdam`、`city:Ams*` — 送信元の都市。\
どちらも GeoIP のデータベースが要る。場所が分からない送信元は、どの国にも都市にも当てはまらない
- 空白や `(` `)` を含む値は `\"…\"` で囲む。中の `\"` と `\\` は `\\` を前に置く
- 並べて書くと AND になる。強さは NOT、AND、OR の順。`kind:sshd (action:login_fail OR action:invalid_user)`

項目: `source` `kind` `action` `severity` `host` `src_ip` `src_port` `dst_ip` `dst_port` `proto` \
`raw` `attr.<名前>` `country` `city`。`host` `kind` `action` `src_ip` `dst_port` `proto` だけの式は事前集計の表から読むので速い。";

const MAX_LEN: usize = 4000;
const MAX_TERMS: usize = 64;
const MAX_DEPTH: usize = 32;

/// 絞り込みに使える項目
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Field {
    Source,
    Kind,
    Action,
    Severity,
    Host,
    SrcIp,
    SrcPort,
    DstIp,
    DstPort,
    Proto,
    /// 生の行。含まれる文字列で探す
    Raw,
    /// `attrs` の項目
    Attr(String),
    /// 送信元の国 (GeoIP で引く)
    Country,
    /// 送信元の都市 (GeoIP で引く)
    City,
}

/// 項目の値の種類
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Class {
    Text,
    Ip,
    Port,
    Raw,
    Attr,
    /// 列ではなく、送信元アドレスを GeoIP で引いて決まる
    Geo,
}

impl Field {
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "source" => Field::Source,
            "kind" => Field::Kind,
            "action" => Field::Action,
            "severity" => Field::Severity,
            "host" => Field::Host,
            "src_ip" => Field::SrcIp,
            "src_port" => Field::SrcPort,
            "dst_ip" => Field::DstIp,
            "dst_port" => Field::DstPort,
            "proto" => Field::Proto,
            "raw" => Field::Raw,
            "country" => Field::Country,
            "city" => Field::City,
            other => match other.strip_prefix("attr.") {
                Some(attr) => Field::Attr(attr_name(attr)?.to_owned()),
                None => invalid!("知らない項目: {other}"),
            },
        })
    }

    pub fn name(&self) -> String {
        match self {
            Field::Attr(a) => format!("attr.{a}"),
            Field::Country => "country".into(),
            Field::City => "city".into(),
            other => other.column().to_owned(),
        }
    }

    /// 表の列の名前 (`Attr` と国、都市は列ではないので空)
    fn column(&self) -> &'static str {
        match self {
            Field::Source => "source",
            Field::Kind => "kind",
            Field::Action => "action",
            Field::Severity => "severity",
            Field::Host => "host",
            Field::SrcIp => "src_ip",
            Field::SrcPort => "src_port",
            Field::DstIp => "dst_ip",
            Field::DstPort => "dst_port",
            Field::Proto => "proto",
            Field::Raw => "raw",
            Field::Attr(_) | Field::Country | Field::City => "",
        }
    }

    fn class(&self) -> Class {
        match self {
            Field::SrcIp | Field::DstIp => Class::Ip,
            Field::SrcPort | Field::DstPort => Class::Port,
            Field::Raw => Class::Raw,
            Field::Attr(_) => Class::Attr,
            Field::Country | Field::City => Class::Geo,
            _ => Class::Text,
        }
    }

    /// 事前集計の表が持っている項目か。国と都市は送信元アドレスの集まりに直すので、ここに入る
    fn in_rollup(&self) -> bool {
        matches!(
            self,
            Field::Host
                | Field::Kind
                | Field::Action
                | Field::SrcIp
                | Field::DstPort
                | Field::Proto
                | Field::Country
                | Field::City
        )
    }
}

/// 列の説明。`/sources` と MCP が「何で絞れるか」を伝えるのに使う
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, utoipa::ToSchema)]
pub struct Column {
    pub name: &'static str,
    /// `string` / `ip` / `port` / `text` / `geo`
    #[serde(rename = "type")]
    pub ty: &'static str,
    /// 事前集計の表にあり、速く読める
    pub rollup: bool,
    pub description: &'static str,
}

/// どのログにも共通の列
pub const COLUMNS: &[Column] = &[
    col("source", "string", false, "パイプラインの名前"),
    col(
        "kind",
        "string",
        true,
        "ログの種類 (リーダーの id。firewall、sshd など)",
    ),
    col(
        "action",
        "string",
        true,
        "動き (drop、login_fail、request など)",
    ),
    col(
        "severity",
        "string",
        false,
        "重さ (info / notice / warn / alert)",
    ),
    col(
        "host",
        "string",
        true,
        "ログを出したホスト (サーバーや機器の名前)",
    ),
    col("src_ip", "ip", true, "送信元アドレス"),
    col("src_port", "port", false, "送信元ポート"),
    col("dst_ip", "ip", false, "宛先アドレス"),
    col("dst_port", "port", true, "宛先ポート"),
    col(
        "proto",
        "string",
        true,
        "プロトコル (tcp / udp / icmp など)",
    ),
    col(
        "raw",
        "text",
        false,
        "生の行。含まれる文字列で探す (秘密はマスク済み)",
    ),
    col(
        "country",
        "geo",
        true,
        "送信元の国。ISO 3166-1 の 2 文字 (JP、US など)。GeoIP で引く",
    ),
    col("city", "geo", true, "送信元の都市の名前。GeoIP で引く"),
];

const fn col(
    name: &'static str,
    ty: &'static str,
    rollup: bool,
    description: &'static str,
) -> Column {
    Column {
        name,
        ty,
        rollup,
        description,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Op {
    Eq,
    Gt,
    Ge,
    Lt,
    Le,
    /// 前方一致
    Prefix,
    /// 含む (`raw` だけ)
    Contains,
}

impl Op {
    fn sql(self) -> &'static str {
        match self {
            Op::Gt => ">",
            Op::Ge => ">=",
            Op::Lt => "<",
            Op::Le => "<=",
            _ => "=",
        }
    }

    fn is_comparison(self) -> bool {
        matches!(self, Op::Gt | Op::Ge | Op::Lt | Op::Le)
    }
}

/// 1 つの条件。作るときに項目と値の組み合わせを確かめるので、中身はいつも正しい
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Term {
    field: Field,
    op: Op,
    value: String,
}

impl Term {
    pub fn new(field: Field, op: Op, value: &str) -> Result<Self> {
        let name = field.name();
        if value.is_empty() {
            invalid!("{name} の値が空");
        }
        if value.len() > 1024 {
            invalid!("{name} の値が長すぎる");
        }
        let mut value = value.to_owned();
        let op = match (field.class(), op) {
            (Class::Raw, Op::Eq | Op::Contains) => Op::Contains,
            (Class::Raw, _) => invalid!("raw は含まれる文字列で探す (raw:\"文字列\")"),
            (_, Op::Contains) => invalid!("{name} に「含む」は使えない"),
            (Class::Port, Op::Prefix) => invalid!("{name} に前方一致は使えない"),
            (Class::Port, op) => {
                if !value.parse::<u16>().is_ok_and(|_| !value.starts_with('+')) {
                    invalid!("{name} は 0 から 65535 の整数にする");
                }
                op
            }
            (Class::Ip, Op::Eq) => match value.parse::<IpAddr>() {
                // 保存してある書き方にそろえる (2001:DB8::1 → 2001:db8::1)
                Ok(ip) => {
                    value = ip.to_string();
                    Op::Eq
                }
                Err(_) => invalid!("{name} は IP アドレスにする (前方一致は末尾に *)"),
            },
            (Class::Ip, Op::Prefix) => {
                if !value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':')
                {
                    invalid!("{name} の前方一致に使えない文字がある");
                }
                value.make_ascii_lowercase();
                Op::Prefix
            }
            (Class::Ip | Class::Text | Class::Geo, op) if op.is_comparison() => {
                invalid!("{name} に大小の比較は使えない")
            }
            (Class::Geo, op) if field == Field::Country => {
                if op != Op::Eq
                    || value.len() != 2
                    || !value.bytes().all(|b| b.is_ascii_alphabetic())
                {
                    invalid!("country は 2 文字の国コードにする (JP、US など)");
                }
                value.make_ascii_uppercase();
                op
            }
            (Class::Attr, op) if op.is_comparison() => {
                if !value.parse::<f64>().is_ok_and(f64::is_finite) {
                    invalid!("{name} と大小を比べる値は数にする");
                }
                op
            }
            (_, op) => op,
        };
        Ok(Term { field, op, value })
    }

    /// 国や都市の条件が、この場所に当てはまるか
    fn matches_place(&self, place: &Place) -> bool {
        match (&self.field, self.op) {
            (Field::Country, _) => place
                .country_code
                .as_deref()
                .is_some_and(|code| code.eq_ignore_ascii_case(&self.value)),
            // 都市の名前は大文字と小文字を区別しない
            (Field::City, op) => place.city.as_deref().is_some_and(|city| {
                let (city, value) = (city.to_lowercase(), self.value.to_lowercase());
                if op == Op::Prefix {
                    city.starts_with(&value)
                } else {
                    city == value
                }
            }),
            _ => false,
        }
    }

    fn push_sql(&self, qb: &mut QueryBuilder<'_, Sqlite>, rollup: bool) {
        let column = self.field.column();
        let value = self.value.clone();
        match (self.field.class(), self.op) {
            (Class::Raw, _) => {
                qb.push("instr(raw, ").push_bind(value).push(") > 0");
            }
            // 問い合わせの前に `Filter::resolve_geo` で送信元アドレスの集まりに直す。
            // 直さずにここへ来たら、何にも当てはまらないことにする
            (Class::Geo, _) => {
                qb.push("0");
            }
            (Class::Attr, op) => {
                let Field::Attr(name) = &self.field else {
                    unreachable!()
                };
                let path = format!("$.{name}");
                match op {
                    // 文字列は中身、数と真偽は JSON での書き方 (404、true) と比べる
                    Op::Eq => {
                        qb.push("COALESCE(CAST(attrs ->> ")
                            .push_bind(path.clone())
                            .push(" AS TEXT) = ")
                            .push_bind(value.clone())
                            .push(" OR (attrs -> ")
                            .push_bind(path)
                            .push(") = ")
                            .push_bind(value)
                            .push(", 0)");
                    }
                    Op::Prefix => {
                        qb.push("COALESCE(instr(CAST(attrs ->> ")
                            .push_bind(path)
                            .push(" AS TEXT), ")
                            .push_bind(value)
                            .push(") = 1, 0)");
                    }
                    // 数として入っている値だけを比べる (文字列は数より常に大きいと扱われてしまう)
                    _ => {
                        qb.push("(typeof(attrs ->> ")
                            .push_bind(path.clone())
                            .push(") IN ('integer', 'real') AND (attrs ->> ")
                            .push_bind(path)
                            .push(format!(") {} ", op.sql()));
                        match value.parse::<i64>() {
                            Ok(n) => qb.push_bind(n),
                            Err(_) => qb.push_bind(value.parse::<f64>().unwrap_or(0.0)),
                        };
                        qb.push(")");
                    }
                }
            }
            (Class::Port, op) => {
                let port: i64 = value.parse().unwrap_or(-1);
                match (op, rollup) {
                    (Op::Eq, true) => qb.push(format!("{column} = ")).push_bind(port),
                    (Op::Eq, false) => qb.push(format!("{column} IS ")).push_bind(port),
                    // 値が無い行は、事前集計では -1、events では NULL
                    (op, true) => qb
                        .push(format!("({column} >= 0 AND {column} {} ", op.sql()))
                        .push_bind(port)
                        .push(")"),
                    (op, false) => qb
                        .push(format!("({column} IS NOT NULL AND {column} {} ", op.sql()))
                        .push_bind(port)
                        .push(")"),
                };
            }
            (_, Op::Prefix) => {
                if rollup {
                    qb.push(format!("instr({column}, "))
                        .push_bind(value)
                        .push(") = 1");
                } else {
                    qb.push(format!("({column} IS NOT NULL AND instr({column}, "))
                        .push_bind(value)
                        .push(") = 1)");
                }
            }
            (_, _) => {
                if rollup {
                    qb.push(format!("{column} = ")).push_bind(value);
                } else {
                    qb.push(format!("{column} IS ")).push_bind(value);
                }
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Expr {
    And(Vec<Expr>),
    Or(Vec<Expr>),
    Not(Box<Expr>),
    Term(Term),
    /// 送信元アドレスがこの中のどれか。国と都市の条件を直したもの。中身は JSON の配列
    SrcIpIn(Arc<str>),
}

impl Expr {
    fn in_rollup(&self) -> bool {
        match self {
            Expr::And(items) | Expr::Or(items) => items.iter().all(Expr::in_rollup),
            Expr::Not(inner) => inner.in_rollup(),
            Expr::Term(term) => term.field.in_rollup(),
            Expr::SrcIpIn(_) => true,
        }
    }

    fn has_geo(&self) -> bool {
        match self {
            Expr::And(items) | Expr::Or(items) => items.iter().any(Expr::has_geo),
            Expr::Not(inner) => inner.has_geo(),
            Expr::Term(term) => term.field.class() == Class::Geo,
            Expr::SrcIpIn(_) => false,
        }
    }

    fn resolve_geo(&self, places: &[(String, Option<Place>)]) -> Expr {
        match self {
            Expr::And(items) => Expr::And(items.iter().map(|e| e.resolve_geo(places)).collect()),
            Expr::Or(items) => Expr::Or(items.iter().map(|e| e.resolve_geo(places)).collect()),
            Expr::Not(inner) => Expr::Not(Box::new(inner.resolve_geo(places))),
            Expr::Term(term) if term.field.class() == Class::Geo => {
                let ips: Vec<&str> = places
                    .iter()
                    .filter(|(_, place)| place.as_ref().is_some_and(|p| term.matches_place(p)))
                    .map(|(ip, _)| ip.as_str())
                    .collect();
                Expr::SrcIpIn(serde_json::to_string(&ips).unwrap_or_default().into())
            }
            other => other.clone(),
        }
    }

    fn push_sql(&self, qb: &mut QueryBuilder<'_, Sqlite>, rollup: bool) {
        match self {
            Expr::And(items) | Expr::Or(items) => {
                let joiner = if matches!(self, Expr::And(_)) {
                    " AND "
                } else {
                    " OR "
                };
                qb.push("(");
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        qb.push(joiner);
                    }
                    item.push_sql(qb, rollup);
                }
                qb.push(")");
            }
            Expr::Not(inner) => {
                qb.push("NOT (");
                inner.push_sql(qb, rollup);
                qb.push(")");
            }
            Expr::Term(term) => term.push_sql(qb, rollup),
            // 配列は 1 つの値として渡すので、アドレスがいくつあってもバインドの数は増えない
            Expr::SrcIpIn(ips) => {
                // 値が無い行は、事前集計では ''、events では NULL
                qb.push(if rollup {
                    "src_ip IN (SELECT value FROM json_each("
                } else {
                    "(src_ip IS NOT NULL AND src_ip IN (SELECT value FROM json_each("
                })
                .push_bind(ips.to_string())
                .push(if rollup { "))" } else { ")))" });
            }
        }
    }
}

/// 絞り込み。既定は「すべて」
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Filter(Option<Expr>);

impl Filter {
    /// 式を読む。空の文字列は「すべて」
    pub fn parse(text: &str) -> Result<Self> {
        if text.len() > MAX_LEN {
            invalid!("filter が長すぎる ({MAX_LEN} バイトまで)");
        }
        let tokens = lex(text)?;
        if tokens.is_empty() {
            return Ok(Filter(None));
        }
        let terms = tokens.iter().filter(|t| matches!(t, Tok::Term(_))).count();
        if terms > MAX_TERMS {
            invalid!("filter の条件が多すぎる ({MAX_TERMS} 個まで)");
        }
        let mut parser = Parser {
            tokens: &tokens,
            pos: 0,
        };
        let expr = parser.or(0)?;
        match parser.peek() {
            None => Ok(Filter(Some(expr))),
            Some(Tok::Close) => invalid!("filter: 閉じかっこが余っている"),
            Some(other) => invalid!("filter: {other} の位置が正しくない"),
        }
    }

    /// 「項目が値に等しい」だけの絞り込み
    pub fn eq(field: Field, value: &str) -> Result<Self> {
        Ok(Filter(Some(Expr::Term(Term::new(field, Op::Eq, value)?))))
    }

    /// 両方を満たすものだけにする
    pub fn and(self, other: Filter) -> Self {
        Filter(match (self.0, other.0) {
            (None, expr) | (expr, None) => expr,
            (Some(Expr::And(mut items)), Some(expr)) => {
                items.push(expr);
                Some(Expr::And(items))
            }
            (Some(a), Some(b)) => Some(Expr::And(vec![a, b])),
        })
    }

    /// 国か都市の条件があるか。あれば、問い合わせの前に [`Filter::resolve_geo`] で直す
    pub fn has_geo(&self) -> bool {
        self.0.as_ref().is_some_and(Expr::has_geo)
    }

    /// 国と都市の条件を「送信元アドレスがこの中のどれか」に直す。
    /// `places` は期間に現れた送信元アドレスと、GeoIP で引いた場所
    pub fn resolve_geo(&self, places: &[(String, Option<Place>)]) -> Filter {
        Filter(self.0.as_ref().map(|expr| expr.resolve_geo(places)))
    }

    pub fn is_all(&self) -> bool {
        self.0.is_none()
    }

    /// 事前集計の表だけで答えられるか。そうでなければ `events` を読む
    pub fn in_rollup(&self) -> bool {
        self.0.as_ref().is_none_or(Expr::in_rollup)
    }

    /// 条件があれば ` AND (…)` を足す。`rollup` は事前集計の表を読むとき
    pub(crate) fn push_and(&self, qb: &mut QueryBuilder<'_, Sqlite>, rollup: bool) {
        if let Some(expr) = &self.0 {
            qb.push(" AND ");
            expr.push_sql(qb, rollup);
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    Open,
    Close,
    And,
    Or,
    Not,
    Term(Expr),
}

impl fmt::Display for Tok {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Tok::Open => "「(」",
            Tok::Close => "「)」",
            Tok::And => "AND",
            Tok::Or => "OR",
            Tok::Not => "NOT",
            Tok::Term(_) => "条件",
        })
    }
}

fn lex(text: &str) -> Result<Vec<Tok>> {
    let bytes = text.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b if b.is_ascii_whitespace() => i += 1,
            b'(' => {
                tokens.push(Tok::Open);
                i += 1;
            }
            b')' => {
                tokens.push(Tok::Close);
                i += 1;
            }
            _ => {
                // 空白かかっこまでが 1 語。"…" の中の空白とかっこは語の一部
                let start = i;
                let mut quoted = false;
                while i < bytes.len() {
                    match bytes[i] {
                        b'\\' if quoted => i += 1,
                        b'"' => quoted = !quoted,
                        b if !quoted && (b.is_ascii_whitespace() || b == b'(' || b == b')') => {
                            break
                        }
                        _ => {}
                    }
                    i += 1;
                }
                if quoted || i > bytes.len() {
                    invalid!("filter: \" が閉じていない");
                }
                // 区切りはどれも ASCII なので、文字の途中で切れることは無い
                tokens.push(word(&text[start..i])?);
            }
        }
    }
    Ok(tokens)
}

fn word(word: &str) -> Result<Tok> {
    let Some((name, spec)) = word.split_once(':') else {
        return Ok(match word.to_ascii_uppercase().as_str() {
            "AND" => Tok::And,
            "OR" => Tok::Or,
            "NOT" => Tok::Not,
            _ => invalid!("filter: 「項目:値」の形で書く: {word}"),
        });
    };
    let field = Field::parse(name)?;
    let (negate, spec) = match spec.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, spec),
    };
    let (mut op, spec) = [(">=", Op::Ge), ("<=", Op::Le), (">", Op::Gt), ("<", Op::Lt)]
        .into_iter()
        .find_map(|(prefix, op)| spec.strip_prefix(prefix).map(|rest| (op, rest)))
        .unwrap_or((Op::Eq, spec));

    let value = if let Some(rest) = spec.strip_prefix('"') {
        unquote(rest, name)?
    } else {
        if spec.contains('"') {
            invalid!("filter: {name} の値は全体を \"…\" で囲む");
        }
        match spec.strip_suffix('*') {
            Some(prefix) if op == Op::Eq && field != Field::Raw => {
                op = Op::Prefix;
                prefix.to_owned()
            }
            _ => spec.to_owned(),
        }
    };
    let term = Expr::Term(Term::new(field, op, &value)?);
    Ok(Tok::Term(if negate {
        Expr::Not(Box::new(term))
    } else {
        term
    }))
}

/// 開く `"` の後ろを受け取り、閉じる `"` までの中身を返す
fn unquote(rest: &str, name: &str) -> Result<String> {
    let mut out = String::with_capacity(rest.len());
    let mut chars = rest.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next @ ('"' | '\\')) => out.push(next),
                _ => invalid!("filter: {name} の値の \\ の後ろは \" か \\ にする"),
            },
            '"' if chars.next().is_none() => return Ok(out),
            '"' => invalid!("filter: {name} の \" の後ろに余分な文字がある"),
            other => out.push(other),
        }
    }
    invalid!("filter: \" が閉じていない")
}

struct Parser<'a> {
    tokens: &'a [Tok],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn or(&mut self, depth: usize) -> Result<Expr> {
        let mut items = vec![self.and(depth)?];
        while self.peek() == Some(&Tok::Or) {
            self.pos += 1;
            items.push(self.and(depth)?);
        }
        Ok(single_or(items, Expr::Or))
    }

    fn and(&mut self, depth: usize) -> Result<Expr> {
        let mut items = vec![self.unary(depth)?];
        loop {
            match self.peek() {
                Some(Tok::And) => self.pos += 1,
                // 並べて書いたものは AND
                Some(Tok::Not | Tok::Open | Tok::Term(_)) => {}
                _ => break,
            }
            items.push(self.unary(depth)?);
        }
        Ok(single_or(items, Expr::And))
    }

    fn unary(&mut self, depth: usize) -> Result<Expr> {
        if depth > MAX_DEPTH {
            invalid!("filter: かっこや NOT の重なりが深すぎる");
        }
        let token = self.peek().cloned();
        self.pos += 1;
        match token {
            Some(Tok::Term(expr)) => Ok(expr),
            Some(Tok::Not) => Ok(Expr::Not(Box::new(self.unary(depth + 1)?))),
            Some(Tok::Open) => {
                let inner = self.or(depth + 1)?;
                if self.peek() != Some(&Tok::Close) {
                    invalid!("filter: かっこが閉じていない");
                }
                self.pos += 1;
                Ok(inner)
            }
            Some(other) => invalid!("filter: {other} の位置が正しくない"),
            None => invalid!("filter: 式が途中で終わっている"),
        }
    }
}

fn single_or(mut items: Vec<Expr>, many: fn(Vec<Expr>) -> Expr) -> Expr {
    if items.len() == 1 {
        items.remove(0)
    } else {
        many(items)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn term(field: Field, op: Op, value: &str) -> Expr {
        Expr::Term(Term::new(field, op, value).unwrap())
    }

    fn parse(text: &str) -> Expr {
        Filter::parse(text).unwrap().0.unwrap()
    }

    #[test]
    fn reads_terms_and_operators() {
        assert_eq!(parse("action:drop"), term(Field::Action, Op::Eq, "drop"));
        assert_eq!(
            parse("action:!drop"),
            Expr::Not(Box::new(term(Field::Action, Op::Eq, "drop")))
        );
        assert_eq!(
            parse("dst_port:>=1024"),
            term(Field::DstPort, Op::Ge, "1024")
        );
        assert_eq!(
            parse("src_ip:203.0.113.*"),
            term(Field::SrcIp, Op::Prefix, "203.0.113.")
        );
        // IPv6 は最初の : までが項目名
        assert_eq!(
            parse("src_ip:2001:DB8::1"),
            term(Field::SrcIp, Op::Eq, "2001:db8::1")
        );
        assert_eq!(
            parse(r#"raw:"Failed password (root)""#),
            term(Field::Raw, Op::Contains, "Failed password (root)")
        );
        assert_eq!(
            parse(r#"attr.path:"/a \"b\" \\ c*""#),
            term(Field::Attr("path".into()), Op::Eq, r#"/a "b" \ c*"#)
        );
        assert_eq!(
            parse("attr.status:>=500"),
            term(Field::Attr("status".into()), Op::Ge, "500")
        );
        // 国コードは大文字にそろえる
        assert_eq!(parse("country:jp"), term(Field::Country, Op::Eq, "JP"));
        assert_eq!(
            parse("country:!JP"),
            Expr::Not(Box::new(term(Field::Country, Op::Eq, "JP")))
        );
        assert_eq!(parse("city:Ams*"), term(Field::City, Op::Prefix, "Ams"));
        assert_eq!(
            parse(r#"city:"New York""#),
            term(Field::City, Op::Eq, "New York")
        );
    }

    #[test]
    fn turns_countries_and_cities_into_source_addresses() {
        let place = |code: &str, city: Option<&str>| {
            Some(Place {
                country_code: Some(code.into()),
                country: None,
                city: city.map(str::to_owned),
                lat: 0.0,
                lon: 0.0,
            })
        };
        let places = [
            ("203.0.113.5".to_owned(), place("NL", Some("Amsterdam"))),
            ("203.0.113.9".to_owned(), place("NL", None)),
            ("192.0.2.10".to_owned(), place("US", Some("Ashburn"))),
            ("10.0.0.1".to_owned(), None),
        ];
        let ips = |text: &str| {
            let filter = Filter::parse(text).unwrap();
            assert!(filter.has_geo() && filter.in_rollup(), "{text}");
            let resolved = filter.resolve_geo(&places);
            assert!(!resolved.has_geo());
            match resolved.0 {
                Some(Expr::SrcIpIn(ips)) => ips.to_string(),
                other => panic!("{text}: {other:?}"),
            }
        };
        assert_eq!(ips("country:nl"), r#"["203.0.113.5","203.0.113.9"]"#);
        assert_eq!(ips("city:amsterdam"), r#"["203.0.113.5"]"#);
        assert_eq!(ips("city:A*"), r#"["203.0.113.5","192.0.2.10"]"#);
        assert_eq!(ips("country:JP"), "[]");
        // ほかの条件はそのまま残る
        let mixed = Filter::parse("kind:sshd NOT country:NL")
            .unwrap()
            .resolve_geo(&places);
        assert!(matches!(
            &mixed.0,
            Some(Expr::And(items)) if matches!(&items[1], Expr::Not(inner) if matches!(**inner, Expr::SrcIpIn(_)))
        ));
        assert!(!Filter::parse("kind:sshd").unwrap().has_geo());
    }

    #[test]
    fn combines_with_precedence() {
        let a = || term(Field::Kind, Op::Eq, "sshd");
        let b = || term(Field::Action, Op::Eq, "login_fail");
        let c = || term(Field::Action, Op::Eq, "invalid_user");
        assert_eq!(
            parse("kind:sshd AND action:login_fail OR action:invalid_user"),
            Expr::Or(vec![Expr::And(vec![a(), b()]), c()])
        );
        assert_eq!(
            parse("kind:sshd (action:login_fail or action:invalid_user)"),
            Expr::And(vec![a(), Expr::Or(vec![b(), c()])])
        );
        assert_eq!(
            parse("NOT kind:sshd action:login_fail"),
            Expr::And(vec![Expr::Not(Box::new(a())), b()])
        );
        assert!(Filter::parse("  ").unwrap().is_all());
    }

    #[test]
    fn rejects_malformed_input() {
        for text in [
            "drop",
            "action:",
            "action:\"\"",
            "nope:1",
            "attr.a'b:1",
            "dst_port:ssh",
            "dst_port:70000",
            "dst_port:22*",
            "src_ip:example.com",
            "src_ip:>10.0.0.1",
            "kind:>a",
            "country:Japan",
            "country:J*",
            "country:>JP",
            "city:>Tokyo",
            "city:",
            "attr.status:>abc",
            "raw:>x",
            "action:drop AND",
            "AND action:drop",
            "action:drop OR OR kind:sshd",
            "(action:drop",
            "action:drop)",
            "()",
            "raw:\"open",
            "raw:\"a\"b",
            "raw:a\"b\"",
            r#"raw:"a\n""#,
        ] {
            let err = Filter::parse(text).expect_err(text);
            assert!(err.downcast_ref::<Invalid>().is_some(), "{text}: {err}");
        }
        assert!(Filter::parse(&"(".repeat(MAX_DEPTH + 2)).is_err());
        assert!(Filter::parse(&"kind:a ".repeat(MAX_TERMS + 1)).is_err());
        assert!(Filter::parse(&"kind:a ".repeat(MAX_TERMS)).is_ok());
    }

    #[test]
    fn knows_which_table_can_answer() {
        assert!(Filter::default().in_rollup());
        assert!(
            Filter::parse("kind:firewall dst_port:<1024 NOT src_ip:10.*")
                .unwrap()
                .in_rollup()
        );
        assert!(!Filter::parse("kind:firewall OR severity:warn")
            .unwrap()
            .in_rollup());
        assert!(!Filter::parse("attr.user:root").unwrap().in_rollup());
        for column in COLUMNS {
            let field = Field::parse(column.name).unwrap();
            assert_eq!(field.in_rollup(), column.rollup, "{}", column.name);
        }
    }
}
