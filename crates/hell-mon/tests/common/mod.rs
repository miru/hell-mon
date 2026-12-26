//! 通し試験の共通の準備: 小さなログを取り込んだデータベースと、それを読むサーバーの状態。

// 試験のファイルごとに別々にコンパイルされ、どれも一部しか使わない
#![allow(dead_code)]

use std::fs;
use std::path::Path;
use std::sync::Arc;

use hell_mon::auth::Auth;
use hell_mon::config::Pipeline;
use hell_mon::geo::{Geo, Network, Place};
use hell_mon::ingest::run_once;
use hell_mon::query::Queries;
use hell_mon::store::SqliteStore;
use hell_mon::web::AppState;

pub const DAY: &str = "2026-12-02";
/// 2026-12-02 00:00 から 12-03 00:00 (日本時間) を UNIX 時刻の秒で
pub const FROM: i64 = 1_796_137_200;
pub const TO: i64 = 1_796_223_600;

fn write(root: &Path, program: &str, lines: &[&str]) {
    let path = root.join(format!("2026/12/02/{program}.log"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text: String = lines.iter().map(|l| format!("{DAY}T{l}\n")).collect();
    fs::write(path, text).unwrap();
}

/// ログ 8 行 (ファイアウォール 3、sshd 2、sudo 1、nginx 2) を取り込んだ状態
/// ユーザーはいない (認証なしで動く)。要るなら `state.auth` で作る
pub async fn state() -> (tempfile::TempDir, AppState) {
    state_with_geo(geo()).await
}

/// 同じログを、渡した GeoIP で読む状態
pub async fn state_with_geo(geo: Geo) -> (tempfile::TempDir, AppState) {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("logs");
    write(
        &root,
        "kernel",
        &[
            "03:14:15+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51234 DPT=3389 SYN URGP=0",
            "03:14:45+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51235 DPT=22 SYN URGP=0",
            "04:00:00+09:00 kern.info kernel: [nft portscan ban] IN=ens3 OUT= SRC=203.0.113.77 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=40001 DPT=23 SYN URGP=0",
        ],
    );
    write(
        &root,
        "sshd-session",
        &[
            "09:06:00+09:00 auth.info sshd-session[1310]: Failed password for root from 203.0.113.5 port 4242 ssh2",
            "09:06:05+09:00 auth.info sshd-session[1311]: Invalid user admin from 203.0.113.9 port 4250",
        ],
    );
    write(
        &root,
        "sudo",
        &["09:01:00+09:00 authpriv.notice sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/mysql -u root --password hunter2hunter2"],
    );
    write(
        &root,
        "nginx-access",
        &[
            r#"10:00:00+09:00 local5.info nginx-access: 192.0.2.10 - - [02/Dec/2026:10:00:00 +0900] "GET /wp-login.php HTTP/1.1" 404 162 "-" "curl/8.5.0""#,
            r#"10:00:02+09:00 local5.info nginx-access: 192.0.2.11 - - [02/Dec/2026:10:00:02 +0900] "GET / HTTP/1.1" 200 5120 "-" "curl/8.5.0""#,
        ],
    );

    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let parsers = hell_mon::builtin_parsers();
    let pipeline = Pipeline {
        name: "helium".into(),
        host: Some("helium".into()),
        root,
        format: None,
        per_host: false,
    };
    run_once(&pipeline, &parsers, &store).await.unwrap();
    let geo = Arc::new(geo);
    let state = AppState {
        arrival: None,
        audit: None,
        findings: None,
        control: None,
        queries: Queries::new(store.pool().clone()).with_geo(geo.clone()),
        parsers: Arc::new(parsers),
        allowed_hosts: Arc::new(vec!["mac.example".into()]),
        auth: Arc::new(Auth::new(store.pool().clone())),
        geo,
        reputation: Arc::new(hell_mon::reputation::Reputation::new(
            store.pool().clone(),
            hell_mon::reputation::Settings::default(),
        )),
        mcp_max_output_chars: hell_mon::mcp::DEFAULT_MAX_OUTPUT_CHARS,
        secure: false,
    };
    (dir, state)
}

fn place(code: &str, country: &str, city: Option<&str>, lat: f64, lon: f64) -> Place {
    Place {
        country_code: Some(code.into()),
        country: Some(country.into()),
        city: city.map(str::to_owned),
        lat,
        lon,
    }
}

/// 試験用の GeoIP。ログに出てくる送信元の一部と、宛先のサーバーに場所を付ける
pub fn geo() -> Geo {
    let ip = |s: &str| s.parse().unwrap();
    Geo::table(
        [
            (
                ip("203.0.113.5"),
                place("NL", "オランダ", Some("Amsterdam"), 52.37, 4.89),
            ),
            (
                ip("203.0.113.9"),
                place("NL", "オランダ", Some("Amsterdam"), 52.37, 4.89),
            ),
            (
                ip("203.0.113.77"),
                place("BR", "ブラジル", None, -10.0, -55.0),
            ),
            (
                ip("192.0.2.10"),
                place("US", "アメリカ", Some("Ashburn"), 39.04, -77.49),
            ),
            (
                ip("198.51.100.20"),
                place("JP", "日本", Some("Tokyo"), 35.69, 139.69),
            ),
        ],
        None,
    )
    .with_networks([
        (ip("203.0.113.5"), network(64500, Some("Example Hosting"))),
        (ip("203.0.113.9"), network(64501, Some("Example Hosting"))),
        (ip("203.0.113.77"), network(64502, None)),
        (ip("192.0.2.10"), network(64503, Some("Example Cloud"))),
    ])
}

fn network(asn: u32, org: Option<&str>) -> Network {
    Network {
        asn,
        org: org.map(str::to_owned),
    }
}
