//! hell-mon の本体。ログの取り込みと、画面・API を配るサーバーを持つ。
//!
//! - [`config`] — 設定ファイル
//! - [`source`] — Mac の日ごとのフォルダからログファイルを見つけて読む
//! - [`store`] — 保存先 ([`store::EventStore`] trait と SQLite の実装)
//! - [`ingest`] — 読む・解析する・保存するをつなぐ
//! - [`filter`] — 絞り込みの式 (`action:drop AND dst_port:22`)
//! - [`geo`] — 送信元アドレスから国と都市を引く (GeoIP)
//! - [`blocks`] — 遮断されたアドレスの検索 (個別か範囲か、解除の予定、理由)
//! - [`control`] — 画面からの手動の遮断と解除 (押したときだけ SSH で命じる)
//! - [`arrival`] — ログが届かなくなっていないかを見る
//! - [`audit`] — 毎日の監査 (hell-audit) が止まっていないかを見る
//! - [`findings`] — 毎日の監査の結果を読む (管理者だけに見せる)
//! - [`auth`] — API のトークンと、画面のログイン
//! - [`query`] — 集計と検索の問い合わせ (画面、API、MCP が共通で使う)
//! - [`receive`] — 監査されるサーバーの報告の受け口 (別のプロセス、別のデータベース)
//! - [`reputation`] — 送信元アドレスの評判を VirusTotal で引いて覚える
//! - [`tls`] — HTTPS の証明書と秘密鍵
//! - [`web`] — 画面と REST API を配る HTTP サーバー
//! - [`mcp`] — AI が問い合わせる MCP サーバー (stdio と `/mcp`)

pub mod arrival;
pub mod attempts;
pub mod audit;
pub mod auth;
pub mod blocks;
pub mod config;
pub mod control;
pub mod filter;
pub mod findings;
pub mod geo;
pub mod ingest;
pub mod mcp;
pub mod prior_use;
pub mod query;
pub mod receive;
pub mod report;
pub mod reputation;
pub mod source;
pub mod store;
pub mod tls;
pub mod web;

use anyhow::{bail, Result};
use hell_mon_core::ParserSet;

use crate::config::Config;

/// 組み込みのパーサー。Rust で書いたリーダーと、組み込みの定義ファイル (`formats/*.toml`)。
/// 新しいリーダーはここに足す。
pub fn builtin_parsers() -> ParserSet {
    with_definitions(Vec::new(), hell_mon_reader_auth::SshdParser::default())
}

/// 設定に合わせたパーサー。組み込みのものに、`[formats] dir` の定義を足す。
/// パイプラインの `format` が、どのパーサーの id でもなければ誤りにする。
pub fn parsers(config: &Config) -> Result<ParserSet> {
    let user = match &config.formats.dir {
        Some(dir) => hell_mon_formats::load_dir(dir)?,
        None => Vec::new(),
    };
    let sshd = match &config.sshd.trusted_networks {
        Some(nets) => hell_mon_reader_auth::SshdParser::new(nets.clone()),
        None => hell_mon_reader_auth::SshdParser::default(),
    };
    let set = with_definitions(user, sshd);
    for p in &config.pipelines {
        if let Some(format) = &p.format {
            if !set.has(format) {
                bail!(
                    "パイプライン {} の format = \"{format}\" という形式は無い (hell-mon parsers で一覧)",
                    p.name
                );
            }
        }
    }
    Ok(set)
}

fn with_definitions(
    user: Vec<hell_mon_formats::DefinedParser>,
    sshd: hell_mon_reader_auth::SshdParser,
) -> ParserSet {
    use hell_mon_core::Parser as _;
    let mut set = ParserSet::new()
        .with(hell_mon_reader_firewall::FirewallParser)
        .with(sshd)
        .with(hell_mon_reader_auth::SudoParser)
        .with(hell_mon_reader_nginx::NginxAccessParser)
        .with(hell_mon_reader_nginx::ApacheAccessParser)
        .with(hell_mon_reader_modsecurity::ModSecurityParser)
        .with(hell_mon_reader_selinux::SelinuxParser)
        .with(hell_mon_reader_apparmor::AppArmorParser)
        .with(hell_mon_reader_webscan::WebscanParser)
        .with(hell_mon_reader_webscan::WebscanBanParser)
        .with(hell_mon_reader_webscan::PortscanBanParser);
    // 自分で書いた定義を先に。同じ id の組み込みの定義は入れない
    for p in user.into_iter().chain(hell_mon_formats::builtin()) {
        if !set.has(p.id()) {
            set = set.with(p);
        }
    }
    set
}
