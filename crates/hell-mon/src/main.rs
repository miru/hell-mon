use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use clap::{Parser as _, Subcommand};
use hell_mon::config::Config;
use hell_mon::ingest::{run_once, Stats};
use hell_mon::store::SqliteStore;

#[derive(clap::Parser)]
#[command(version, about = "ログを集計して可視化する hell-mon")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// ログを読み、解析して SQLite に保存する
    Ingest {
        /// 設定ファイル
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// 読み終えても終わらず、新しい行を待ち続ける
        #[arg(short, long)]
        follow: bool,
        /// --follow のとき、新しい行を見に行く間隔 (秒)
        #[arg(long, default_value_t = 2)]
        interval: u64,
    },
    /// 画面と読み取り専用の API を配る
    Serve {
        /// 設定ファイル
        #[arg(short, long, default_value = "config.toml")]
        config: PathBuf,
        /// 待ち受けるアドレス。設定ファイルの [server] listen より優先する
        #[arg(short, long)]
        listen: Option<SocketAddr>,
    },
    /// 組み込みのパーサーと、それぞれが出す項目を表示する
    Parsers,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .init();

    match Cli::parse().command {
        Command::Parsers => {
            for p in hell_mon::builtin_parsers().iter() {
                println!("{} (v{}): {}", p.id(), p.version(), p.programs().join(", "));
                for f in p.fields() {
                    println!(
                        "  {:<16} {:<7} {}",
                        f.name,
                        format!("{:?}", f.ty).to_lowercase(),
                        f.description
                    );
                }
            }
        }
        Command::Serve { config, listen } => {
            let config = Config::load(&config)?;
            let listen = listen.unwrap_or(config.server.listen);
            if !listen.ip().is_loopback() {
                tracing::warn!(
                    "{listen} はこのマシンの外からも届く。認証はまだ無いので、信頼できる経路に限ること"
                );
            }
            let store = SqliteStore::open(&config.database).await?;
            let state = hell_mon::web::AppState {
                queries: hell_mon::query::Queries::new(store.pool().clone()),
                parsers: Arc::new(hell_mon::builtin_parsers()),
                allowed_hosts: Arc::new(config.server.allowed_hosts),
            };
            hell_mon::web::serve(listen, state).await?;
        }
        Command::Ingest {
            config,
            follow,
            interval,
        } => {
            let config = Config::load(&config)?;
            let store = SqliteStore::open(&config.database).await?;
            let parsers = hell_mon::builtin_parsers();
            loop {
                for pipeline in &config.pipelines {
                    match run_once(pipeline, &parsers, &store).await {
                        Ok(stats) => report(&pipeline.name, stats),
                        // 待ち受け中は、外付け SSD が一時的に見えないなどの失敗で止まらない
                        Err(e) if follow => tracing::error!(pipeline = %pipeline.name, "{e:#}"),
                        Err(e) => return Err(e),
                    }
                }
                if !follow {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(interval.max(1))) => {}
                    _ = tokio::signal::ctrl_c() => break,
                }
            }
        }
    }
    Ok(())
}

fn report(pipeline: &str, stats: Stats) {
    if stats.lines > 0 {
        tracing::info!(
            pipeline,
            lines = stats.lines,
            events = stats.events,
            skipped = stats.skipped,
            failures = stats.failures,
            "取り込んだ"
        );
    }
}
