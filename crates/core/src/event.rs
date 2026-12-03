//! 正規化イベント。共通項目は列、形式固有の項目は `attrs` に入れる。

use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use time::{OffsetDateTime, UtcOffset};

use crate::parser::Record;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Notice,
    Warn,
    Alert,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Notice => "notice",
            Severity::Warn => "warn",
            Severity::Alert => "alert",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEvent {
    /// ログ本来の時刻 (UTC)
    #[serde(with = "time::serde::rfc3339")]
    pub ts: OffsetDateTime,
    /// パイプライン名
    pub source: String,
    /// パーサー id
    pub kind: String,
    /// drop / ban / login_ok / login_fail / request など
    pub action: Option<String>,
    pub severity: Severity,
    /// 発生ホスト
    pub host: Option<String>,
    pub src_ip: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    /// tcp / udp / icmp など (小文字)
    pub proto: Option<String>,
    /// 形式固有の項目。パーサーの `fields()` で宣言したもの
    pub attrs: Map<String, Value>,
    /// 生の行。外から来た文字列を含むので、表示するときはエスケープする
    pub raw: String,
}

impl LogEvent {
    /// 行の時刻・パイプライン名・ホスト・生の行を埋めたイベントを作る。残りはパーサーが埋める。
    pub fn from_record(rec: &Record<'_>, kind: &str) -> Self {
        LogEvent {
            ts: rec.env.ts.to_offset(UtcOffset::UTC),
            source: rec.source.to_owned(),
            kind: kind.to_owned(),
            action: None,
            severity: Severity::Info,
            host: rec.host.map(str::to_owned),
            src_ip: None,
            src_port: None,
            dst_ip: None,
            dst_port: None,
            proto: None,
            attrs: Map::new(),
            raw: rec.raw.to_owned(),
        }
    }

    pub fn attr(&mut self, key: &str, value: impl Into<Value>) -> &mut Self {
        self.attrs.insert(key.to_owned(), value.into());
        self
    }
}
