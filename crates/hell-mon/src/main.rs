use std::io::IsTerminal as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Result};
use clap::{Parser as _, Subcommand};
use hell_mon::auth::{Auth, Role};
use hell_mon::config::{Config, Listen};
use hell_mon::ingest::{run_once, Stats};
use hell_mon::receive::{Kind, ReceiveStore};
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
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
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
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long)]
        config: Option<PathBuf>,
        /// 待ち受けるアドレス (127.0.0.1:8317 か https://127.0.0.1:8317 の形)。何度も書ける。
        /// 設定ファイルの [server] listen より優先する
        #[arg(short, long)]
        listen: Vec<Listen>,
    },
    /// AI のクライアントから起動して使う MCP サーバー (標準入出力で話す)
    Mcp {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// 監査されるサーバーの報告を受け取る。設定に [receive] があるときだけ動く
    Receive {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
        /// 書かなければ受け口を動かす
        #[command(subcommand)]
        action: Option<ReceiveAction>,
    },
    /// 画面にログインするユーザーを作る、一覧する、変える、消す
    User {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: UserAction,
    },
    /// API と MCP のトークン (ユーザーごと) を作る、一覧する、消す
    Token {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: TokenAction,
    },
    /// HTTPS の証明書を作る、確かめる
    Tls {
        /// 設定ファイル。書かなければ ./config.toml、無ければ既定の置き場所 (Mac は ~/Library/Application Support/hell-mon、ほかは ~/.config/hell-mon) のもの、Linux ではそれも無ければ /etc/hell-mon/config.toml
        #[arg(short, long, global = true)]
        config: Option<PathBuf>,
        #[command(subcommand)]
        action: TlsAction,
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
enum TlsAction {
    /// 自己署名の証明書と秘密鍵を作る。置く先は [server.tls] の cert と key、
    /// 書いていなければデータベースと同じフォルダの tls/cert.pem と tls/key.pem
    Generate {
        /// 証明書に書く名前やアドレス (開くときに使うもの)。何度も書ける。localhost と 127.0.0.1、
        /// ::1、設定の listen のアドレスと allowed_hosts の名前は、書かなくても入る
        #[arg(short, long)]
        name: Vec<String>,
        /// 有効な日数
        #[arg(long, default_value_t = 825)]
        days: u32,
        /// すでにある証明書と秘密鍵を作り直す
        #[arg(long)]
        force: bool,
    },
    /// いまの証明書と秘密鍵を読めるか確かめ、証明書のフィンガープリントを表示する
    Check,
}

#[derive(Subcommand)]
enum UserAction {
    /// ユーザーを作る。パスワードは聞かれたときに打つ (画面には出ない)
    Add {
        /// ユーザー名 (英小文字、数字、- と _)
        name: String,
        /// 役割 (admin か viewer)。書かなければ、管理者がまだいないときは admin、いれば viewer
        #[arg(long)]
        role: Option<Role>,
        /// パスワードを標準入力の 1 行目から読む (スクリプトから使うとき)
        #[arg(long)]
        password_stdin: bool,
    },
    /// ユーザーの一覧
    List,
    /// パスワードを決め直す。そのユーザーはすべての端末からログアウトする
    Passwd {
        name: String,
        /// パスワードを標準入力の 1 行目から読む
        #[arg(long)]
        password_stdin: bool,
    },
    /// 役割を変える
    Role {
        name: String,
        /// admin か viewer
        role: Role,
    },
    /// 止める。ログインもトークンも通らなくなる (消さずに残す)
    Disable { name: String },
    /// 止めたユーザーを戻す
    Enable { name: String },
    /// すべての端末からログアウトさせる
    Logout { name: String },
    /// 消す。そのユーザーのトークンも消える
    Remove { name: String },
}

#[derive(Subcommand)]
enum ReceiveAction {
    /// サーバーを登録し、送るためのトークンを標準出力に出す (表示はこの 1 回だけ)
    Add {
        /// Ansible の inventory の名前
        host: String,
    },
    /// 登録したサーバーと、最後に受け取った時刻の一覧
    List,
    /// トークンを作り直して標準出力に出す。前のものはすぐに使えなくなる
    Rotate { host: String },
    /// 登録と、そのサーバーの報告を全部消す
    Remove {
        host: String,
        /// 消してよいことの確認
        #[arg(long, required = true)]
        yes: bool,
    },
    /// 監査ツールが読む形で、フォルダに書き出す。最後の受信のあとで断った報告があれば、
    /// 書き出したうえで、理由を出して 0 以外で終わる
    Export {
        /// 毎日の報告でなく、パッケージだけの報告の、サーバーごとに最新の 1 件を書き出す
        #[arg(long)]
        packages: bool,
        /// 書き出す先。無いか、空のフォルダ
        dir: PathBuf,
    },
}

#[derive(Subcommand)]
enum TokenAction {
    /// 新しいトークンを作って表示する (表示はこの 1 回だけ)
    Add {
        /// 何に使うトークンか分かる名前 (英小文字、数字、- と _)
        name: String,
        /// 持ち主のユーザー。ユーザーが 1 人だけなら書かなくてよい
        #[arg(short, long)]
        user: Option<String>,
    },
    /// トークンの一覧
    List {
        /// このユーザーのものだけ。書かなければ全員の分
        #[arg(short, long)]
        user: Option<String>,
    },
    /// トークンを消す
    Remove {
        name: String,
        /// 持ち主のユーザー。ユーザーが 1 人だけなら書かなくてよい
        #[arg(short, long)]
        user: Option<String>,
    },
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
            let audit = config.audit_watch();
            let findings = config.audit_reports();
            let arrival = config.arrival_watch();
            let listen = if listen.is_empty() {
                config.server.listen.clone()
            } else {
                listen
            };
            let store = SqliteStore::open(&config.database).await?;
            let auth = Auth::new(store.pool().clone());
            import_tokens(&auth, &config).await?;
            if !auth.required().await? {
                if let Some(open) = listen.iter().find(|l| !l.addr.ip().is_loopback()) {
                    bail!(
                        "{open} はこのマシンの外からも届くのに、ユーザーが 1 人もいない。\
                         先に `hell-mon user add <名前>` で管理者を作ること"
                    );
                }
                tracing::info!("ユーザーがいないので、認証なしで動く (このマシンの中からだけ届く)");
            } else {
                let users = auth.users().await?;
                tracing::info!("ユーザー {} 人で認証する", users.len());
                let readers = findings.iter().flat_map(|f| &f.readers);
                for name in readers.filter(|name| !users.iter().any(|u| u.name == **name)) {
                    tracing::warn!("[audit] readers の {name} という名前のユーザーはいない");
                }
                if users.iter().all(|u| !u.has_password || u.disabled) {
                    tracing::warn!(
                        "パスワードのあるユーザーがいないので、画面にはログインできない。\
                         `hell-mon user passwd <名前>` でパスワードを決めること"
                    );
                }
            }
            let tls = if listen.iter().any(|l| l.tls) {
                if config.server.tls.is_none() {
                    bail!(
                        "https:// で待ち受けるには、設定の [server.tls] に証明書 (cert) と秘密鍵 (key) を書く。\
                         自己署名のものは `hell-mon tls generate` で作れる"
                    );
                }
                let files = config.tls_files();
                let tls = files.load(false).await?;
                tracing::info!("証明書 {} で HTTPS を使う", files.cert.display());
                tokio::spawn(files.watch(tls.clone(), false));
                Some(tls)
            } else {
                None
            };
            if let Some(open) = listen.iter().find(|l| !l.tls && !l.addr.ip().is_loopback()) {
                tracing::warn!(
                    "{open} は平文の HTTP。経路を見られる相手にはトークンもログも読めるので、\
                     閉じた経路 (Tailscale など) でだけ使うこと"
                );
            }
            let to_home = |h: hell_mon::config::HomeConfig| hell_mon::geo::Home {
                lat: h.lat,
                lon: h.lon,
                label: h.label,
                source: "config",
            };
            let home = config.geoip.home.map(to_home);
            let homes = config
                .geoip
                .homes
                .into_iter()
                .map(|(host, h)| (host, to_home(h)))
                .collect();
            let geo = Arc::new(
                hell_mon::geo::Geo::open(config.geoip.database, home)
                    .with_asn(config.geoip.asn_database)
                    .with_homes(homes),
            );
            let queries = hell_mon::query::Queries::new(store.pool().clone())
                .with_geo(geo.clone())
                .with_block_hours(config.blocks.hours());
            let reputation = Arc::new(hell_mon::reputation::Reputation::new(
                store.pool().clone(),
                config.virustotal.settings(),
            ));
            if reputation.enabled() {
                tracing::info!("VirusTotal で送信元の評判を引く");
                tokio::spawn(reputation.clone().run_auto(queries.clone()));
            }
            let control = match config.manual_block {
                Some(settings) => {
                    let control = hell_mon::control::Control::new(store.pool().clone(), settings);
                    control.recover().await?;
                    Some(Arc::new(control))
                }
                None => None,
            };
            let state = hell_mon::web::AppState {
                control,
                arrival,
                audit,
                findings,
                queries,
                reputation,
                parsers: Arc::new(parsers),
                allowed_hosts: Arc::new(config.server.allowed_hosts),
                auth: Arc::new(auth),
                geo,
                mcp_max_output_chars: config.mcp.max_output_chars,
                secure: false,
            };
            hell_mon::web::serve(&listen, tls, state).await?;
        }
        Command::Mcp { config } => {
            // 標準出力は MCP のやり取りに使うので、ログは標準エラーにだけ出す (上で設定済み)
            let config = Config::load(&Config::locate(config))?;
            let parsers = hell_mon::parsers(&config)?;
            let store = SqliteStore::open(&config.database).await?;
            let audit = config.audit_watch();
            let findings = config.audit_reports();
            let arrival = config.arrival_watch();
            // 国と都市、組織を答えるために、画面と同じデータベースを読む
            let geo = Arc::new(
                hell_mon::geo::Geo::open(config.geoip.database, None)
                    .with_asn(config.geoip.asn_database),
            );
            let server = hell_mon::mcp::HellMonMcp::new(
                hell_mon::query::Queries::new(store.pool().clone())
                    .with_geo(geo)
                    .with_block_hours(config.blocks.hours()),
                Arc::new(parsers),
            )
            .with_reputation(Arc::new(hell_mon::reputation::Reputation::new(
                store.pool().clone(),
                config.virustotal.settings(),
            )))
            .with_arrival(arrival)
            .with_audit(audit)
            .with_findings(findings)
            .with_max_output_chars(config.mcp.max_output_chars);
            hell_mon::mcp::serve_stdio(server).await?;
        }
        Command::Tls { config, action } => {
            let config = Config::load(&Config::locate(config))?;
            let files = config.tls_files();
            match action {
                TlsAction::Generate { name, days, force } => {
                    let mut names: Vec<String> =
                        vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
                    names.extend(config.server.listen.iter().map(|l| l.addr.ip().to_string()));
                    let receive = config.receive.iter().flat_map(|r| &r.listen);
                    names.extend(receive.map(|l| l.addr.ip().to_string()));
                    names.extend(config.server.allowed_hosts.iter().cloned());
                    names.extend(name);
                    let made = hell_mon::tls::generate(&names, days)?;
                    made.write(&files, force)?;
                    println!("証明書: {}", files.cert.display());
                    println!("秘密鍵: {} (持ち主だけが読める)", files.key.display());
                    println!("名前: {}", made.names.join(", "));
                    println!("有効: {} 日", made.days);
                    println!("SHA-256: {}", made.fingerprint);
                    if config.server.tls.is_none() {
                        eprintln!(
                            "\n使うには、設定ファイルに次を足し、listen のアドレスの先頭に https:// を付ける:\n\n\
                             [server.tls]\ncert = {:?}\nkey = {:?}",
                            files.cert, files.key
                        );
                    }
                    eprintln!(
                        "\n自己署名なので、ブラウザは最初に警告を出す。上の SHA-256 と、\
                         ブラウザが出す証明書のフィンガープリントが同じことを確かめること"
                    );
                }
                TlsAction::Check => {
                    files.load(false).await?;
                    println!("証明書: {}", files.cert.display());
                    println!("秘密鍵: {}", files.key.display());
                    println!("SHA-256: {}", files.fingerprint()?);
                }
            }
        }
        Command::Receive { config, action } => {
            let config = Config::load(&Config::locate(config))?;
            match action {
                None => hell_mon::receive::run(&config).await?,
                Some(action) => {
                    let store = ReceiveStore::open(&config.receive_database()).await?;
                    receive_command(&store, action).await?;
                }
            }
        }
        Command::User { config, action } => {
            let config = Config::load(&Config::locate(config))?;
            let store = SqliteStore::open(&config.database).await?;
            let auth = Auth::new(store.pool().clone());
            import_tokens(&auth, &config).await?;
            user_command(&auth, action).await?;
        }
        Command::Token { config, action } => {
            let config = Config::load(&Config::locate(config))?;
            let store = SqliteStore::open(&config.database).await?;
            let auth = Auth::new(store.pool().clone());
            import_tokens(&auth, &config).await?;
            token_command(&auth, action).await?;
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

/// 前の版のトークンのファイルがあれば、最初の管理者のものとして取り込む
async fn import_tokens(auth: &Auth, config: &Config) -> Result<()> {
    let path = config.token_file();
    if let Some(done) = auth.import_token_file(&path).await? {
        tracing::info!(
            "前の版のトークンのファイル {} から、トークン {} 個をユーザー {} のものとして取り込んだ{}",
            path.display(),
            done.tokens.len(),
            done.user,
            done.moved_to
                .map(|p| format!(" (元のファイルは {})", p.display()))
                .unwrap_or_default()
        );
        if done.created_user {
            tracing::warn!(
                "管理者 {name} を作った。画面にログインするには `hell-mon user passwd {name}` で\
                 パスワードを決めること (それまではトークンだけが通る)",
                name = done.user
            );
        }
    }
    Ok(())
}

/// パスワードを読む。端末なら 2 回打ってもらい (画面には出さない)、`stdin` なら 1 行目を読む
fn read_password(stdin: bool) -> Result<String> {
    if stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        return Ok(line.trim_end_matches(['\r', '\n']).to_owned());
    }
    if !std::io::stdin().is_terminal() {
        bail!("パスワードを聞けない (端末ではない)。--password-stdin で標準入力から渡す");
    }
    let first = rpassword::prompt_password("パスワード: ")?;
    hell_mon::auth::check_password(&first)?;
    let second = rpassword::prompt_password("もう一度: ")?;
    if first != second {
        bail!("2 回のパスワードが違う");
    }
    Ok(first)
}

/// UNIX 時刻の秒を `2026-12-05 00:30Z` (UTC) の形に
fn when(ts: Option<i64>) -> String {
    ts.and_then(|t| time::OffsetDateTime::from_unix_timestamp(t).ok())
        .and_then(|t| {
            t.format(time::macros::format_description!(
                "[year]-[month]-[day] [hour]:[minute]Z"
            ))
            .ok()
        })
        .unwrap_or_else(|| "-".to_owned())
}

async fn receive_command(store: &ReceiveStore, action: ReceiveAction) -> Result<()> {
    match action {
        ReceiveAction::Add { host } => println!("{}", store.add(&host).await?),
        ReceiveAction::Rotate { host } => println!("{}", store.rotate(&host).await?),
        ReceiveAction::Remove { host, yes: _ } => store.remove(&host).await?,
        ReceiveAction::Export { packages, dir } => {
            let kind = if packages {
                Kind::Packages
            } else {
                Kind::Inventory
            };
            // 書き出しは全部のホストで終えてから、断った報告があることを知らせる
            let mut rejected = 0;
            for h in store.export(&dir, kind).await? {
                if let Some((at, reason)) = h.arrival(kind).rejected() {
                    eprintln!("{}: {} に断った: {reason}", h.name, when(Some(at / 1000)));
                    rejected += 1;
                }
            }
            anyhow::ensure!(
                rejected == 0,
                "書き出したが、最後の受信のあとで報告を断ったサーバーが {rejected} 台ある"
            );
        }
        ReceiveAction::List => {
            for h in store.hosts().await? {
                let last = |kind| {
                    let arrival = h.arrival(kind);
                    let rejected = arrival.rejected().map_or(String::new(), |(at, reason)| {
                        format!("  {} に断った: {reason}", when(Some(at / 1000)))
                    });
                    let at = when(arrival.received_at.map(|ms| ms / 1000));
                    format!("最後の受信 {at}{rejected}")
                };
                let daily = last(Kind::Inventory);
                println!("{:<20}  報告 {:>4}  {daily}", h.name, h.reports);
                // 送っていないサーバーには出さない
                if h.packages.received_at.is_some() || h.packages.rejected().is_some() {
                    println!("{:<20}  パッケージだけ  {}", "", last(Kind::Packages));
                }
            }
        }
    }
    Ok(())
}

async fn user_command(auth: &Auth, action: UserAction) -> Result<()> {
    match action {
        UserAction::Add {
            name,
            role,
            password_stdin,
        } => {
            let role = match role {
                Some(role) => role,
                None if auth.users().await?.iter().any(|u| u.role == Role::Admin) => Role::Viewer,
                None => Role::Admin,
            };
            let password = read_password(password_stdin)?;
            auth.add_user(&name, role, Some(&password)).await?;
            eprintln!("ユーザー {name} ({role}) を作った。動いている serve にもすぐに効く");
        }
        UserAction::List => {
            let users = auth.users().await?;
            if users.is_empty() {
                eprintln!("ユーザーはいない。`hell-mon user add <名前>` で作る");
            }
            for u in users {
                let mut notes = Vec::new();
                if u.disabled {
                    notes.push("止めてある");
                }
                if !u.has_password {
                    notes.push("パスワードなし");
                }
                let notes = if notes.is_empty() {
                    String::new()
                } else {
                    format!("  ({})", notes.join("、"))
                };
                println!(
                    "{:<20} {:<6}  トークン {:>2}  端末 {:>2}  最後のログイン {}{notes}",
                    u.name,
                    u.role.as_str(),
                    u.tokens,
                    u.sessions,
                    when(u.last_login_at),
                );
            }
        }
        UserAction::Passwd {
            name,
            password_stdin,
        } => {
            auth.user(&name).await?;
            let password = read_password(password_stdin)?;
            auth.set_password(&name, &password).await?;
            eprintln!("{name} のパスワードを変えた。{name} はすべての端末からログアウトした");
        }
        UserAction::Role { name, role } => {
            auth.set_role(&name, role).await?;
            eprintln!("{name} を {role} にした");
        }
        UserAction::Disable { name } => {
            auth.set_disabled(&name, true).await?;
            eprintln!("{name} を止めた。ログインもトークンも通らない (enable で戻せる)");
        }
        UserAction::Enable { name } => {
            auth.set_disabled(&name, false).await?;
            eprintln!("{name} を戻した");
        }
        UserAction::Logout { name } => {
            let n = auth.end_sessions(&name, None).await?;
            eprintln!("{name} のセッションを {n} 個終えた");
        }
        UserAction::Remove { name } => {
            auth.remove_user(&name).await?;
            eprintln!("{name} と、そのトークンを消した");
        }
    }
    Ok(())
}

/// `--user` を省いたとき、ユーザーが 1 人だけならその人にする
async fn owner(auth: &Auth, user: Option<String>) -> Result<String> {
    if let Some(user) = user {
        return Ok(user);
    }
    let users = auth.users().await?;
    match users.as_slice() {
        [only] => Ok(only.name.clone()),
        [] => bail!("ユーザーがいない。先に `hell-mon user add <名前>` で作る"),
        _ => bail!("ユーザーが何人かいるので、--user <ユーザー> で持ち主を書く"),
    }
}

async fn token_command(auth: &Auth, action: TokenAction) -> Result<()> {
    match action {
        TokenAction::Add { name, user } => {
            let user = owner(auth, user).await?;
            let made = auth.add_token(&user, &name).await?;
            println!("{}", made.token);
            eprintln!(
                "{user} のトークン {name} を作った。上の 1 行がトークンで、もう表示できないので控えること。\
                 動いている serve にもすぐに効く"
            );
        }
        TokenAction::List { user } => {
            let tokens = auth.tokens(user.as_deref()).await?;
            if tokens.is_empty() {
                eprintln!("トークンは無い");
            }
            for t in tokens {
                println!(
                    "{:<20} {:<24} 作った日 {}  最後に使った日 {}",
                    t.user,
                    t.name,
                    when(Some(t.created_at)),
                    when(t.last_used_at)
                );
            }
        }
        TokenAction::Remove { name, user } => {
            let user = owner(auth, user).await?;
            auth.remove_token_named(&user, &name).await?;
            eprintln!("{user} のトークン {name} を消した。動いている serve でももう通らない");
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
