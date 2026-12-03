//! API の通し試験: ログを取り込み、画面が使う入口から読めること。

use std::fs;
use std::path::Path;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hell_mon::config::Pipeline;
use hell_mon::ingest::run_once;
use hell_mon::query::Queries;
use hell_mon::store::SqliteStore;
use hell_mon::web::{router, AppState};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const DAY: &str = "2026-12-02";
/// 2026-12-02 00:00 から 12-03 00:00 (日本時間) を UNIX 時刻の秒で
const RANGE: &str = "from=1796137200&to=1796223600";

fn write(root: &Path, program: &str, lines: &[&str]) {
    let path = root.join(format!("2026/12/02/{program}.log"));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let text: String = lines.iter().map(|l| format!("{DAY}T{l}\n")).collect();
    fs::write(path, text).unwrap();
}

async fn app() -> (tempfile::TempDir, axum::Router) {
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
    };
    run_once(&pipeline, &parsers, &store).await.unwrap();
    let state = AppState {
        queries: Queries::new(store.pool().clone()),
        parsers: Arc::new(parsers),
        allowed_hosts: Arc::new(vec!["mac.example".into()]),
    };
    (dir, router(state))
}

async fn get_from(app: &axum::Router, host: &str, path: &str) -> (StatusCode, Value) {
    let req = Request::get(path)
        .header("host", host)
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn get(app: &axum::Router, path: &str) -> Value {
    let (status, body) = get_from(app, "127.0.0.1:8317", path).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

#[tokio::test]
async fn summary_counts_by_kind_and_action() {
    let (_dir, app) = app().await;
    let body = get(&app, &format!("/api/v1/summary?{RANGE}")).await;
    assert_eq!(body["total"], 8);
    assert_eq!(body["previous_total"], 0);
    assert_eq!(body["unique_src_ips"], 5);
    let groups = body["groups"].as_array().unwrap();
    let count = |kind: &str, action: &str| {
        groups
            .iter()
            .find(|g| g["kind"] == kind && g["action"] == action)
            .map(|g| g["count"].as_i64().unwrap())
    };
    assert_eq!(count("firewall", "drop"), Some(2));
    assert_eq!(count("firewall", "ban"), Some(1));
    assert_eq!(count("sshd", "login_fail"), Some(1));
    assert_eq!(count("nginx_access", "request"), Some(2));

    // 絞り込みは要約にも効く
    let body = get(&app, &format!("/api/v1/summary?{RANGE}&src_ip=203.0.113.5")).await;
    assert_eq!(body["total"], 3);
}

#[tokio::test]
async fn aggregate_groups_buckets_and_reads_attrs() {
    let (_dir, app) = app().await;

    let top = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=src_ip&limit=1"),
    )
    .await;
    assert_eq!(top["table"], "rollup_1m");
    assert_eq!(top["rows"][0]["keys"][0], "203.0.113.5");
    assert_eq!(top["rows"][0]["value"], 3);

    // 値が無い項目は null で返る (sshd の行に宛先ポートは無い)
    let ports = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=dst_port&kind=sshd"),
    )
    .await;
    assert_eq!(ports["rows"][0]["keys"][0], Value::Null);

    let series = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=kind&bucket=3600&kind=firewall"),
    )
    .await;
    let rows = series["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["value"], 2);
    assert_eq!(
        rows[1]["t"].as_i64().unwrap() - rows[0]["t"].as_i64().unwrap(),
        3600
    );

    // attrs の項目は events から読む。数は数のまま返る
    let status = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=attr.status&kind=nginx_access"),
    )
    .await;
    assert_eq!(status["table"], "events");
    let keys: Vec<i64> = status["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["keys"][0].as_i64().unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    assert!(keys.contains(&404) && keys.contains(&200));

    let unique = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&metric=unique_src_ips&kind=firewall"),
    )
    .await;
    assert_eq!(unique["rows"][0]["value"], 2);
}

#[tokio::test]
async fn events_filter_page_and_stay_masked() {
    let (_dir, app) = app().await;

    let page = get(&app, &format!("/api/v1/events?{RANGE}&limit=3")).await;
    let events = page["events"].as_array().unwrap();
    assert_eq!(events.len(), 3);
    assert_eq!(events[0]["kind"], "nginx_access"); // 新しい順
    let cursor = page["next_cursor"].as_str().unwrap();
    let mut seen = events.len();
    let mut cursor = Some(cursor.to_owned());
    while let Some(c) = cursor {
        let page = get(&app, &format!("/api/v1/events?{RANGE}&limit=3&cursor={c}")).await;
        seen += page["events"].as_array().unwrap().len();
        cursor = page["next_cursor"].as_str().map(str::to_owned);
    }
    assert_eq!(seen, 8);

    let not_found = get(&app, &format!("/api/v1/events?{RANGE}&attr.status=404")).await;
    assert_eq!(not_found["events"].as_array().unwrap().len(), 1);
    assert_eq!(not_found["events"][0]["attrs"]["path"], "/wp-login.php");

    let invalid = get(
        &app,
        &format!("/api/v1/events?{RANGE}&attr.invalid_user=true"),
    )
    .await;
    assert_eq!(invalid["events"].as_array().unwrap().len(), 1);

    // パスワードはどこにも出ない
    let sudo = get(&app, &format!("/api/v1/events?{RANGE}&kind=sudo")).await;
    let text = sudo.to_string();
    assert!(text.contains("--password ***"), "{text}");
    assert!(!text.contains("hunter2"));
    let commands = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=attr.command&kind=sudo"),
    )
    .await;
    assert!(!commands.to_string().contains("hunter2"));

    let id = sudo["events"][0]["id"].as_i64().unwrap();
    let one = get(&app, &format!("/api/v1/events/{id}")).await;
    assert_eq!(one["kind"], "sudo");
}

#[tokio::test]
async fn ip_profile_and_sources() {
    let (_dir, app) = app().await;
    let ip = get(&app, &format!("/api/v1/entities/ip/203.0.113.5?{RANGE}")).await;
    assert_eq!(ip["total"], 3);
    assert_eq!(ip["first_seen"], "2026-12-01T18:14:15Z");
    assert_eq!(ip["last_seen"], "2026-12-02T00:06:00Z");

    let sources = get(&app, "/api/v1/sources").await;
    let ids: Vec<&str> = sources["parsers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["firewall", "sshd", "sudo", "nginx_access"]);
    assert_eq!(sources["pipelines"][0]["pipeline"], "helium");
    assert_eq!(sources["pipelines"][0]["files"], 4);
}

#[tokio::test]
async fn rejects_bad_requests_and_unknown_hosts() {
    let (_dir, app) = app().await;
    let host = "127.0.0.1:8317";
    for path in [
        "/api/v1/summary?range=forever",
        "/api/v1/summary?from=10",
        "/api/v1/summary?typo=1",
        "/api/v1/aggregate?group_by=raw",
        "/api/v1/aggregate?group_by=attr.a%27b",
        "/api/v1/aggregate?group_by=kind,action,src_ip,proto",
        "/api/v1/aggregate?range=7d&bucket=60",
        "/api/v1/events?cursor=x",
        "/api/v1/entities/ip/not-an-ip",
    ] {
        let (status, body) = get_from(&app, host, path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert!(body["error"]["message"].is_string());
    }
    assert_eq!(
        get_from(&app, host, "/api/v1/events/999999").await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        get_from(&app, host, "/api/v1/nothing").await.0,
        StatusCode::NOT_FOUND
    );

    // 名前で来た要求は、設定に書いた名前だけ通す
    let path = "/api/v1/sources";
    assert_eq!(
        get_from(&app, "evil.example", path).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        get_from(&app, "mac.example:8317", path).await.0,
        StatusCode::OK
    );
    assert_eq!(
        get_from(&app, "localhost:8317", path).await.0,
        StatusCode::OK
    );
    assert_eq!(get_from(&app, "[::1]:8317", path).await.0, StatusCode::OK);
}
