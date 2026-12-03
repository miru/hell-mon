//! hell-mon の共通部品。
//!
//! - [`envelope`] — Mac の rsyslog が書く 1 行の外枠 (`時刻 facility.severity tag 本文`) を分ける
//! - [`event`] — すべてのリーダーが出す正規化イベント [`LogEvent`]
//! - [`parser`] — 本文を解析するプラグインの [`Parser`] trait と、その集まり [`ParserSet`]
//! - [`redact`] — パスワード、トークン、API キーらしい部分のマスク
//!   (定義ファイルで書く形式は `hell-mon-formats` crate)
//! - [`testing`] — `fixtures/*.log` と期待値 JSON を突き合わせる共通テスト

pub mod envelope;
pub mod event;
pub mod parser;
pub mod redact;
pub mod testing;

pub use envelope::{Envelope, EnvelopeError};
pub use event::{LogEvent, Severity};
pub use parser::{FieldSpec, FieldType, Outcome, ParseError, Parser, ParserSet, Record};
pub use redact::{redact, MASK};
