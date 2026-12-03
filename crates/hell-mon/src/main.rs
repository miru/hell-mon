use std::io::IsTerminal as _;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser as _, Subcommand};
use hell_mon::auth::{Auth, TokenFile};
use hell_mon::config::Config;
use hell_mon::ingest::{run_once, Stats};
use hell_mon::store::SqliteStore;
use tracing::Level;
use tracing_subscriber::filter::Targets;
use tracing_subscriber::layer::SubscriberExt as _;
use tracing_subscriber::util::SubscriberInitExt as _;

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
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所のもの
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// 読み終えても終わらず、新しい行を待ち続ける
        #[arg(short, long)]
        follow: bool,
        /// --follow のとき、新しい行を見に行く間隔 (秒)
        #[arg(long, default_value_t = 2)]
        interval: u64,
    },
    /// 画面、REST API、MCP (/mcp) を配る
    Serve {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所のもの
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// 待ち受けるアドレス。設定ファイルの [server] listen より優先する
        #[arg(short, long)]
        listen: Option<SocketAddr>,
    },
    /// AI のクライアントから起動して使う MCP サーバー (標準入出力で話す)
    Mcp {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所のもの
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// API のトークンを作る、一覧する、消す
    Token {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所のもの
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: TokenAction,
    },
    /// パーサー (定義ファイルの形式も含む) と、それぞれが出す項目を表示する
    Parsers {
        /// 設定ファイル。[formats] dir の定義も表示する。書かなければ ./config.toml、
        /// 無ければ既定の置き場所のもの。それも無ければ組み込みのものだけ
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// ログの形式の定義ファイルを確かめる
    Formats {
        #[command(subcommand)]
        action: FormatsAction,
    },
}

#[derive(Subcommand)]
enum FormatsAction {
    /// 定義ファイルでサンプルのログを読んでみて、1 行ごとの結果を表示する (保存はしない)
    Check {
        /// 定義ファイル (.toml)
        definition: PathBuf,
        /// サンプルのログ。hell-mon が読む形 (時刻 facility.severity 本文) でも、機器が出した
        /// ままの行でもよい
        log: PathBuf,
        /// 結果を表示する行数の上限 (集計はすべての行でする)
        #[arg(long, default_value_t = 20)]
        limit: usize,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// 新しいトークンを作って表示する (表示はこの 1 回だけ)
    Add {
        /// 何に使うトークンか分かる名前 (英小文字、数字、- と _)
        name: String,
    },
    /// トークンの名前の一覧
    List,
    /// トークンを消す
    Remove { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    // rmcp は MCP の呼び出しのたびに INFO を出すので、警告からにする
    let levels = Targets::new()
        .with_default(Level::INFO)
        .with_target("rmcp", Level::WARN);
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                // ファイルに書かれるとき (AI のクライアントが起動したときなど) は色の記号を付けない
                .with_ansi(std::io::stderr().is_terminal()),
        )
        .with(levels)
        .init();

    match Cli::parse().command {
        Command::Parsers { config } => {
            let path = Config::locate(config.clone());
            let parsers = if config.is_some() || path.exists() {
                hell_mon::parsers(&Config::load(&path)?)?
            } else {
                hell_mon::builtin_parsers()
            };
            for p in parsers.iter() {
                let programs = match p.programs() {
                    [] => "パイプラインの format で選ぶ".to_owned(),
                    programs => programs.join(", "),
                };
                println!("{} (v{}): {}", p.id(), p.version(), programs);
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
        Command::Formats {
            action:
                FormatsAction::Check {
                    definition,
                    log,
                    limit,
                },
        } => check_format(&definition, &log, limit)?,
        Command::Serve { config, listen } => {
            let config = Config::load(&Config::locate(config))?;
            let parsers = hell_mon::parsers(&config)?;
            let listen = listen.unwrap_or(config.server.listen);
            let tokens = TokenFile::load(&config.token_file())?;
            if tokens.entries.is_empty() {
                if !listen.ip().is_loopback() {
                    bail!(
                        "{listen} はこのマシンの外からも届くのに、トークンが 1 つも無い。\
                         先に `hell-mon token add <名前>` でトークンを作ること"
                    );
                }
                tracing::info!("トークンが無いので、認証なしで動く (このマシンの中からだけ届く)");
            } else {
                tracing::info!("トークン {} 個で認証する", tokens.entries.len());
            }
            let store = SqliteStore::open(&config.database).await?;
            let home = config.geoip.home.map(|h| hell_mon::geo::Home {
                lat: h.lat,
                lon: h.lon,
                label: h.label,
                source: "config",
            });
            let geo = Arc::new(hell_mon::geo::Geo::open(config.geoip.database, home));
            let queries = hell_mon::query::Queries::new(store.pool().clone()).with_geo(geo.clone());
            let reputation = Arc::new(hell_mon::reputation::Reputation::new(
                store.pool().clone(),
                config.virustotal.settings(),
            ));
            if reputation.enabled() {
                tracing::info!("VirusTotal で送信元の評判を引く");
                tokio::spawn(reputation.clone().run_auto(queries.clone()));
            }
            let state = hell_mon::web::AppState {
                queries,
                reputation,
                parsers: Arc::new(parsers),
                allowed_hosts: Arc::new(config.server.allowed_hosts),
                auth: Arc::new(Auth::new(&tokens)),
                geo,
                mcp_max_output_chars: config.mcp.max_output_chars,
            };
            hell_mon::web::serve(listen, state).await?;
        }
        Command::Mcp { config } => {
            // 標準出力は MCP のやり取りに使うので、ログは標準エラーにだけ出す (上で設定済み)
            let config = Config::load(&Config::locate(config))?;
            let parsers = hell_mon::parsers(&config)?;
            let store = SqliteStore::open(&config.database).await?;
            // 国と都市を答えるために、画面と同じ GeoIP のデータベースを読む
            let geo = Arc::new(hell_mon::geo::Geo::open(config.geoip.database, None));
            let server = hell_mon::mcp::HellMonMcp::new(
                hell_mon::query::Queries::new(store.pool().clone()).with_geo(geo),
                Arc::new(parsers),
            )
            .with_reputation(Arc::new(hell_mon::reputation::Reputation::new(
                store.pool().clone(),
                config.virustotal.settings(),
            )))
            .with_max_output_chars(config.mcp.max_output_chars);
            hell_mon::mcp::serve_stdio(server).await?;
        }
        Command::Token { config, action } => {
            let path = Config::load(&Config::locate(config))?.token_file();
            let mut tokens = TokenFile::load(&path)?;
            match action {
                TokenAction::Add { name } => {
                    let token = tokens.add(&name)?;
                    tokens.save(&path)?;
                    println!("{token}");
                    eprintln!(
                        "トークン {name} を作った。上の 1 行がトークンで、もう表示できないので控えること。\n\
                         動いている serve は、再起動すると新しいトークンを受け付ける"
                    );
                }
                TokenAction::List => {
                    for entry in &tokens.entries {
                        println!("{}", entry.name);
                    }
                    if tokens.entries.is_empty() {
                        eprintln!("トークンは無い ({})", path.display());
                    }
                }
                TokenAction::Remove { name } => {
                    if !tokens.remove(&name) {
                        bail!("名前 {name} のトークンは無い");
                    }
                    tokens.save(&path)?;
                    eprintln!(
                        "トークン {name} を消した。動いている serve は再起動するまで受け付け続ける"
                    );
                }
            }
        }
        Command::Ingest {
            config,
            follow,
            interval,
        } => {
            let config = Config::load(&Config::locate(config))?;
            let store = SqliteStore::open(&config.database).await?;
            let parsers = hell_mon::parsers(&config)?;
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

/// 定義ファイルでサンプルのログを読み、1 行ごとの結果と集計を表示する
fn check_format(definition: &std::path::Path, log: &std::path::Path, limit: usize) -> Result<()> {
    use hell_mon_core::{redact, Outcome, Parser as _, ParserSet, Record};

    let parser = hell_mon_formats::load_file(definition)?;
    let id = parser.id();
    let set = ParserSet::new().with(parser);
    let text = std::fs::read_to_string(log)
        .map_err(|e| anyhow::anyhow!("{} を読めない: {e}", log.display()))?;

    let (mut events, mut skipped, mut failed) = (0usize, 0usize, 0usize);
    for (i, line) in text.lines().enumerate() {
        // 取り込みと同じく、秘密らしい部分を隠してから読む
        let line = redact(line);
        // 機器が出したままの行なら、外枠を仮に付ける
        let wrapped;
        let line = if Record::parse(&line, "check", None).is_ok() {
            line.as_ref()
        } else {
            wrapped = format!("1970-01-01T00:00:00Z user.info {line}");
            &wrapped
        };
        let rec = Record::parse(line, "check", None)
            .map_err(|e| anyhow::anyhow!("{} 行目: {e}", i + 1))?
            .with_format(Some(id));
        let shown = match set.process(&rec) {
            Outcome::Events(evs) if evs.is_empty() => {
                skipped += 1;
                "記録しない".to_owned()
            }
            Outcome::Events(evs) => {
                events += evs.len();
                let mut v = serde_json::to_value(&evs[0])?;
                if let Some(obj) = v.as_object_mut() {
                    obj.remove("raw");
                    obj.remove("source");
                    obj.retain(|_, v| !v.is_null());
                }
                v.to_string()
            }
            Outcome::Unmatched => {
                skipped += 1;
                "扱わない".to_owned()
            }
            Outcome::Error { error, .. } => {
                failed += 1;
                format!("読めない: {error}")
            }
        };
        if i < limit {
            println!("{:>5}: {shown}", i + 1);
        }
    }
    println!("{id}: イベント {events} 件、記録しない行 {skipped}、読めない行 {failed}");
    if failed > 0 {
        bail!("読めない行がある");
    }
    Ok(())
}
