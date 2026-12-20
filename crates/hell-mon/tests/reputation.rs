//! 評判の通し試験: VirusTotal の代わりの小さなサーバーに問い合わせ、覚え、REST API と MCP から読めること。

mod common;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use axum::Json;
use common::{FROM, TO};
use hell_mon::reputation::{Level, Reputation, Secret, Settings};
use hell_mon::store::SqliteStore;
use hell_mon::web::router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const KEY: &str = "test-key-0123456789abcdef";

#[derive(Clone, Default)]
struct Fake {
    /// アドレスごとの (悪性, 疑わしい) の数。無いアドレスは 404
    stats: Arc<HashMap<&'static str, (i64, i64)>>,
    hits: Arc<AtomicUsize>,
}

async fn report(
    State(fake): State<Fake>,
    Path(ip): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    fake.hits.fetch_add(1, Ordering::SeqCst);
    if headers.get("x-apikey").and_then(|v| v.to_str().ok()) != Some(KEY) {
        let error = json!({ "error": { "code": "WrongCredentialsError" } });
        return (StatusCode::UNAUTHORIZED, Json(error));
    }
    match fake.stats.get(ip.as_str()) {
        Some(&(malicious, suspicious)) => (
            StatusCode::OK,
            Json(
                json!({ "data": { "id": ip, "type": "ip_address", "attributes": {
                    "reputation": -3,
                    "last_analysis_stats": {
                        "malicious": malicious, "suspicious": suspicious,
                        "harmless": 60, "undetected": 30, "timeout": 0
                    }
                }}}),
            ),
        ),
        None => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": { "code": "NotFoundError" } })),
        ),
    }
}

/// VirusTotal の代わり。問い合わせ先の URL と、受けた回数を返す
async fn fake_virustotal() -> (String, Arc<AtomicUsize>) {
    let fake = Fake {
        stats: Arc::new(HashMap::from([
            ("203.0.113.5", (9, 2)),
            ("203.0.113.9", (1, 0)),
            ("203.0.113.77", (0, 0)),
            ("192.0.2.10", (0, 1)),
        ])),
        hits: Arc::default(),
    };
    let hits = fake.hits.clone();
    let app = axum::Router::new()
        .route("/ip_addresses/{ip}", get(report))
        .with_state(fake);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, hits)
}

fn settings(key: Option<&str>) -> Settings {
    Settings {
        api_key: key.map(Secret::new),
        ..Settings::default()
    }
}

struct Setup {
    _dir: tempfile::TempDir,
    app: axum::Router,
    reputation: Arc<Reputation>,
    queries: hell_mon::query::Queries,
    hits: Arc<AtomicUsize>,
}

async fn setup(settings: Settings) -> Setup {
    let (url, hits) = fake_virustotal().await;
    let (dir, mut state) = common::state().await;
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let reputation = Arc::new(Reputation::for_test(store.pool().clone(), settings, &url));
    state.reputation = reputation.clone();
    Setup {
        _dir: dir,
        queries: state.queries.clone(),
        app: router(state),
        reputation,
        hits,
    }
}

fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

async fn get_json(app: &axum::Router, path: &str) -> Value {
    let req = Request::get(path)
        .header("host", "127.0.0.1:8317")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

async fn call(app: &axum::Router, name: &str, args: Value) -> Value {
    let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": args } });
    let req = Request::post("/mcp")
        .header("host", "127.0.0.1:8317")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18")
        .body(Body::from(body.to_string()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let text = body["result"]["content"][0]["text"].as_str().unwrap();
    assert!(body["result"]["isError"] != true, "{name}: {text}");
    serde_json::from_str(text).unwrap()
}

#[tokio::test]
async fn looks_up_once_and_remembers() {
    let s = setup(settings(Some(KEY))).await;
    let red = s.reputation.get(ip("203.0.113.5")).await.unwrap().unwrap();
    assert_eq!(red.level, Some(Level::Red));
    assert_eq!(red.status, "checked");
    assert_eq!(
        red.link,
        "https://www.virustotal.com/gui/ip-address/203.0.113.5"
    );
    assert!(red.checked_at.is_some());
    let level = |text: &'static str| {
        let reputation = s.reputation.clone();
        async move { reputation.get(ip(text)).await.unwrap().unwrap().level }
    };
    assert_eq!(level("203.0.113.9").await, Some(Level::Yellow));
    assert_eq!(level("192.0.2.10").await, Some(Level::Yellow));
    assert_eq!(level("203.0.113.77").await, Some(Level::Green));
    assert_eq!(s.hits.load(Ordering::SeqCst), 4);

    // 2 回目は覚えている結果を返し、問い合わせない
    assert_eq!(level("203.0.113.5").await, Some(Level::Red));
    assert_eq!(s.hits.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn remembers_addresses_virustotal_does_not_know() {
    let s = setup(settings(Some(KEY))).await;
    let unknown = s.reputation.get(ip("192.0.2.99")).await.unwrap().unwrap();
    assert_eq!(unknown.level, None);
    assert_eq!(unknown.status, "checked");
    s.reputation.get(ip("192.0.2.99")).await.unwrap();
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn keeps_within_the_request_limit() {
    let s = setup(Settings {
        requests_per_minute: 2,
        ..settings(Some(KEY))
    })
    .await;
    for text in ["203.0.113.5", "203.0.113.9", "203.0.113.77", "192.0.2.10"] {
        s.reputation.get(ip(text)).await.unwrap();
    }
    // 1 分に 2 回まで。3 つ目からは問い合わせず、まだ引いていないと答える
    assert_eq!(s.hits.load(Ordering::SeqCst), 2);
    let third = s.reputation.get(ip("203.0.113.77")).await.unwrap().unwrap();
    assert_eq!((third.level, third.status), (None, "pending"));
}

#[tokio::test]
async fn without_a_key_only_links() {
    let s = setup(settings(None)).await;
    let rep = s.reputation.get(ip("203.0.113.5")).await.unwrap().unwrap();
    assert_eq!((rep.level, rep.status), (None, "disabled"));
    assert!(rep.link.ends_with("/203.0.113.5"));
    assert!(!s.reputation.refresh_one(&s.queries).await.unwrap());
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_rejected_key_stops_asking_and_is_not_leaked() {
    let s = setup(settings(Some("wrong-key-999"))).await;
    let rep = s.reputation.get(ip("203.0.113.5")).await.unwrap().unwrap();
    assert_eq!((rep.level, rep.status), (None, "pending"));
    // 断られたあとは、しばらく問い合わせない
    s.reputation.get(ip("203.0.113.9")).await.unwrap();
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    assert!(!format!("{:?}", s.reputation).contains("wrong-key-999"));
}

#[tokio::test]
async fn private_addresses_are_never_sent() {
    // 本番と同じ決まり (内側と予約済みのアドレスは引かない) で確かめる
    let (url, hits) = fake_virustotal().await;
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let mut reputation = Reputation::new(store.pool().clone(), settings(Some(KEY)));
    reputation.set_api_base(&url);
    for text in [
        "192.168.1.10",
        "10.0.0.1",
        "127.0.0.1",
        "203.0.113.5",
        "fd00::1",
    ] {
        assert_eq!(reputation.get(ip(text)).await.unwrap(), None, "{text}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let cached = reputation
        .cached_many(&[ip("192.168.1.10"), ip("8.8.8.8")])
        .await
        .unwrap();
    assert!(cached[0].is_none());
    assert_eq!(cached[1].as_ref().unwrap().status, "pending");
}

#[tokio::test]
async fn auto_lookup_walks_the_top_sources() {
    let s = setup(settings(Some(KEY))).await;
    // 試験のログは 2026-12-02 のもので「この 24 時間」に入らないので、何も引かない
    assert!(!s.reputation.refresh_one(&s.queries).await.unwrap());
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn rest_api_returns_levels_and_links() {
    let s = setup(settings(Some(KEY))).await;
    // 一覧は覚えているものだけ。まだ引いていないので pending で、問い合わせない
    let path = "/api/v1/reputation?ips=203.0.113.5,203.0.113.9";
    let body = get_json(&s.app, path).await;
    assert_eq!(body["enabled"], true);
    assert_eq!(body["reputations"]["203.0.113.5"]["status"], "pending");
    assert_eq!(s.hits.load(Ordering::SeqCst), 0);

    // 1 つのアドレスの入口は問い合わせる
    let one = get_json(&s.app, "/api/v1/entities/ip/203.0.113.5/reputation").await;
    assert_eq!(one["level"], "red");
    assert_eq!(
        one["link"],
        "https://www.virustotal.com/gui/ip-address/203.0.113.5"
    );
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);

    let body = get_json(&s.app, path).await;
    assert_eq!(body["reputations"]["203.0.113.5"]["level"], "red");
    assert_eq!(body["reputations"]["203.0.113.9"]["level"], Value::Null);
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
    // API キーはどの応答にも出ない
    assert!(!body.to_string().contains(KEY) && !one.to_string().contains(KEY));
}

#[tokio::test]
async fn mcp_carries_the_same_levels() {
    let s = setup(settings(Some(KEY))).await;
    let day = json!({ "from": FROM.to_string(), "to": TO.to_string() });
    let mut args = day.clone();
    args["ip"] = json!("203.0.113.5");
    let body = call(&s.app, "lookup_ip", args).await;
    assert_eq!(body["reputation"]["level"], "red");
    assert_eq!(
        body["reputation"]["link"],
        "https://www.virustotal.com/gui/ip-address/203.0.113.5"
    );
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);

    // 一覧のツールは覚えている評判だけを付け、問い合わせない
    let summary = call(&s.app, "get_summary", day.clone()).await;
    assert_eq!(summary["top_src_ips"][0]["src_ip"], "203.0.113.5");
    assert_eq!(summary["top_src_ips"][0]["reputation"], "red");
    assert!(summary["top_src_ips"][1].get("reputation").is_none());
    let events = call(&s.app, "search_events", day).await;
    let events = events["events"].as_array().unwrap();
    assert!(events
        .iter()
        .all(|e| (e["src_ip"] == "203.0.113.5") == (e["src_reputation"] == "red")));
    assert!(events.iter().any(|e| e["src_reputation"] == "red"));
    assert_eq!(s.hits.load(Ordering::SeqCst), 1);
}

/// 問い合わせ先が別の場所へ送ろうとしても、API キーを付けたまま付いていかない
#[tokio::test]
async fn the_api_key_does_not_follow_a_redirect() {
    let (elsewhere, hits) = fake_virustotal().await;
    let app = axum::Router::new().route(
        "/ip_addresses/{ip}",
        get(move |Path(ip): Path<String>| async move {
            axum::response::Redirect::temporary(&format!("{elsewhere}/ip_addresses/{ip}"))
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let dir = tempfile::tempdir().unwrap();
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let reputation = Reputation::for_test(store.pool().clone(), settings(Some(KEY)), &url);
    let answer = reputation.get(ip("203.0.113.5")).await;
    assert!(
        !matches!(&answer, Ok(Some(a)) if a.level.is_some()),
        "{answer:?}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
