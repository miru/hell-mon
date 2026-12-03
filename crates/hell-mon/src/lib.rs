//! hell-mon の本体。ログの取り込みと、画面・API を配るサーバーを持つ。
//!
//! - [`config`] — 設定ファイル
//! - [`source`] — Mac の日ごとのフォルダからログファイルを見つけて読む
//! - [`store`] — 保存先 ([`store::EventStore`] trait と SQLite の実装)
//! - [`ingest`] — 読む・解析する・保存するをつなぐ
//! - [`query`] — 集計と検索の問い合わせ (画面、API、MCP が共通で使う)
//! - [`web`] — 画面と読み取り専用の API を配る HTTP サーバー

pub mod config;
pub mod ingest;
pub mod query;
pub mod source;
pub mod store;
pub mod web;

use hell_mon_core::ParserSet;

/// 組み込みのパーサー。新しいリーダーはここに足す。
pub fn builtin_parsers() -> ParserSet {
    ParserSet::new()
        .with(hell_mon_reader_firewall::FirewallParser)
        .with(hell_mon_reader_auth::SshdParser)
        .with(hell_mon_reader_auth::SudoParser)
        .with(hell_mon_reader_nginx::NginxAccessParser)
}
