//! hell-mon の本体。ログの取り込みと、画面・API を配るサーバーを持つ。
//!
//! - [`config`] — 設定ファイル
//! - [`source`] — Mac の日ごとのフォルダからログファイルを見つけて読む
//! - [`store`] — 保存先 ([`store::EventStore`] trait と SQLite の実装)
//! - [`ingest`] — 読む・解析する・保存するをつなぐ
//! - [`filter`] — 絞り込みの式 (`action:drop AND dst_port:22`)
//! - [`geo`] — 送信元アドレスから国と都市を引く (GeoIP)
//! - [`auth`] — API のトークンと、画面のログイン
//! - [`query`] — 集計と検索の問い合わせ (画面、API、MCP が共通で使う)
//! - [`reputation`] — 送信元アドレスの評判を VirusTotal で引いて覚える
//! - [`tls`] — HTTPS の証明書と秘密鍵
//! - [`web`] — 画面と REST API を配る HTTP サーバー
//! - [`mcp`] — AI が問い合わせる MCP サーバー (stdio と `/mcp`)

pub mod auth;
pub mod config;
pub mod filter;
pub mod geo;
pub mod ingest;
pub mod mcp;
pub mod query;
pub mod reputation;
pub mod source;
pub mod store;
pub mod tls;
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
