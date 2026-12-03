//! hell-mon の本体。今はログの取り込みだけを持つ。
//!
//! - [`config`] — 設定ファイル
//! - [`source`] — Mac の日ごとのフォルダからログファイルを見つけて読む
//! - [`store`] — 保存先 ([`store::EventStore`] trait と SQLite の実装)
//! - [`ingest`] — 読む・解析する・保存するをつなぐ

pub mod config;
pub mod ingest;
pub mod source;
pub mod store;

use hell_mon_core::ParserSet;

/// 組み込みのパーサー。新しいリーダーはここに足す。
pub fn builtin_parsers() -> ParserSet {
    ParserSet::new()
        .with(hell_mon_reader_firewall::FirewallParser)
        .with(hell_mon_reader_auth::SshdParser)
        .with(hell_mon_reader_auth::SudoParser)
        .with(hell_mon_reader_nginx::NginxAccessParser)
}
