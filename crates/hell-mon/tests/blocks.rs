//! 遮断された IP の検索の通し試験: ログを取り込み、検索、REST API、MCP から読めること。

mod common;

use std::fs;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use common::{FROM, TO};
use hell_mon::blocks::{Block, BlockArgs, BlockPage, BlockScope, BlockSearch, BlockStatus};
use hell_mon::config::Pipeline;
use hell_mon::query::{Queries, TimeRange};
use hell_mon::store::SqliteStore;
use hell_mon::web::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const RANGE: &str = "from=1796137200&to=1796223600";
const DAY: TimeRange = TimeRange { from: FROM, to: TO };
/// 2026-12-02 12:00 (日本時間)
const NOON: i64 = FROM + 12 * 3600;

/// 共通のログ (portscan の登録 1 件を含む) に、遮断のログを足した状態
async fn state() -> (tempfile::TempDir, AppState) {
    let (dir, state) = common::state().await;
    let root = dir.path().join("blocks");
    let write = |program: &str, lines: &[&str]| {
        let path = root.join(format!("2026/12/02/{program}.log"));
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let text: String = lines.iter().map(|l| format!("2026-12-02T{l}\n")).collect();
        fs::write(path, text).unwrap();
    };
    write(
        "webscan",
        &[
            r#"01:00:00+09:00 local7.info webscan 198.51.100.7 probe 404 443 "GET /.env""#,
            r#"01:00:01+09:00 local7.info webscan 198.51.100.7 probe 404 443 "GET /wp-login.php""#,
            r#"01:00:02+09:00 local7.info webscan 198.51.100.7 probe 404 443 "GET /.git/config""#,
            r#"02:00:00+09:00 local7.info webscan 198.51.100.8 attack 444 443 "POST /login""#,
        ],
    );
    write(
        "nginx-error",
        &[
            r#"02:00:00+09:00 local5.err nginx-error: 2026/12/02 02:00:00 [error] 1#1: *5 [client 198.51.100.8] ModSecurity: Access denied with code 444 (phase 2). Matched "Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `1' ) [file "/etc/nginx/modsec/a.conf"] [line "1"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected"] [data ""] [severity "2"] [ver "OWASP_CRS/4.0.0"] [maturity "0"] [accuracy "0"] [hostname "192.0.2.1"] [uri "/login"] [unique_id "1.2"] [ref ""], client: 198.51.100.8, server: example.com, request: "POST /login HTTP/1.1", host: "example.com""#,
        ],
    );
    write(
        "webscan-ban",
        &[
            "00:30:00+09:00 daemon.info webscan-ban[10] [webscan restore] SRC=192.0.2.50 REMAINING=3600",
            "01:00:03+09:00 daemon.info webscan-ban[10] [webscan ban] SRC=198.51.100.7 CLASS=probe HITS=3",
            "02:00:01+09:00 daemon.info webscan-ban[10] [webscan ban] SRC=198.51.100.8 CLASS=attack HITS=1",
            "02:00:01.5+09:00 daemon.info webscan-ban[10] [webscan net] SRC=198.51.100.0/24 SOURCES=2",
            "03:00:00+09:00 daemon.info webscan-ban[10] [webscan ban] SRC=2001:db8:1:2::/64 CLASS=trap HITS=1",
        ],
    );
    write(
        "sudo",
        &["02:30:00+09:00 authpriv.notice sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/sbin/nft delete element inet webscan ban4 { 198.51.100.8 }"],
    );
    write(
        "kernel",
        &[
            "04:10:00+09:00 kern.info kernel: [nft portscan net] IN=ens3 OUT= SRC=203.0.113.130 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=40001 DPT=8080 SYN URGP=0",
            "05:00:00+09:00 kern.info kernel: [nft scanblock in] IN=ens3 OUT= SRC=192.0.2.200 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=40001 DPT=23 SYN URGP=0",
            "06:00:00+09:00 kern.info kernel: [nft scanblock in] IN=ens3 OUT= SRC=192.0.2.200 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=40002 DPT=22 SYN URGP=0",
            "06:30:00+09:00 kern.info kernel: [nft geoblock out] IN= OUT=ens3 SRC=198.51.100.20 DST=192.0.2.201 LEN=44 PROTO=TCP SPT=40002 DPT=443 SYN URGP=0",
        ],
    );
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let pipeline = Pipeline {
        name: "blocks".into(),
        host: Some("helium".into()),
        root,
        format: None,
        per_host: false,
    };
    hell_mon::ingest::run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .unwrap();
    (dir, state)
}

async fn search(queries: &Queries, args: BlockArgs) -> BlockPage {
    let search = BlockSearch::new(args).unwrap();
    queries.blocks(DAY, &search, NOON).await.unwrap()
}

fn find<'a>(page: &'a BlockPage, target: &str) -> &'a Block {
    let found = page.blocks.iter().find(|b| b.target == target);
    found.unwrap_or_else(|| panic!("{target}: {page:#?}"))
}

fn targets(page: &BlockPage) -> Vec<&str> {
    page.blocks.iter().map(|b| b.target.as_str()).collect()
}

#[tokio::test]
async fn each_block_has_its_scope_end_and_reason() {
    let (_dir, state) = state().await;
    let page = search(&state.queries, BlockArgs::default()).await;
    // 新しい順。復元の記録しか無い 192.0.2.50 は、遮断が前の日なので期間に入らない
    assert_eq!(
        targets(&page),
        [
            "203.0.113.0/24",
            "203.0.113.77",
            "2001:db8:1:2::/64",
            "198.51.100.0/24",
            "198.51.100.8",
            "198.51.100.7",
        ]
    );
    assert_eq!((page.total, page.next_offset), (6, None));

    let probe = find(&page, "198.51.100.7");
    assert_eq!((probe.scope, probe.prefix), (BlockScope::Address, None));
    assert_eq!(probe.status, BlockStatus::Active);
    assert_eq!(probe.host.as_deref(), Some("helium"));
    // 01:00:03 (日本時間) に遮断し、24 時間後に外れる
    assert_eq!(probe.blocked_at.as_deref(), Some("2026-12-01T16:00:03Z"));
    assert_eq!(probe.expires_at.as_deref(), Some("2026-12-02T16:00:03Z"));
    assert_eq!(probe.reason.code, "probe");
    assert_eq!(probe.reason.hits, Some(3));
    assert_eq!(
        probe.reason.paths,
        ["/.git/config", "/wp-login.php", "/.env"]
    );

    let attack = find(&page, "198.51.100.8");
    assert_eq!(attack.status, BlockStatus::Lifted);
    assert_eq!(attack.ended_at.as_deref(), Some("2026-12-01T17:30:00Z"));
    let rule = &attack.reason.rules[0];
    assert_eq!(rule.rule_id.as_deref(), Some("942100"));
    assert_eq!(rule.msg.as_deref(), Some("SQL Injection Attack Detected"));
    assert_eq!(rule.uri.as_deref(), Some("/login"));

    // /24 は、個別の解除では外れない
    let net = find(&page, "198.51.100.0/24");
    assert_eq!((net.scope, net.prefix), (BlockScope::Net, Some(24)));
    assert_eq!(net.status, BlockStatus::Active);
    assert_eq!(net.reason.sources, Some(2));
    assert_eq!(net.reason.addresses, ["198.51.100.7", "198.51.100.8"]);

    let v6 = find(&page, "2001:db8:1:2::/64");
    assert_eq!((v6.scope, v6.prefix), (BlockScope::Net, Some(64)));
    assert_eq!(v6.reason.code, "trap");

    let scan = find(&page, "203.0.113.77");
    assert_eq!(scan.scope, BlockScope::Address);
    assert_eq!(
        (scan.reason.code.as_str(), &scan.reason.ports),
        ("portscan", &vec![23])
    );
    assert_eq!(scan.country_code.as_deref(), Some("BR"));
    let scan = find(&page, "203.0.113.0/24");
    assert_eq!(scan.reason.code, "portscan_net");
    assert_eq!(scan.reason.ports[0], 8080);
    assert_eq!(scan.reason.addresses[0], "203.0.113.130");
}

#[tokio::test]
async fn lists_have_no_end_and_count_what_they_dropped() {
    let (_dir, state) = state().await;
    let args = BlockArgs {
        mechanism: Some("all".into()),
        scope: Some("list".into()),
        ..BlockArgs::default()
    };
    let page = search(&state.queries, args).await;
    // 送信のときは、宛先が相手
    assert_eq!(targets(&page), ["192.0.2.201", "192.0.2.200"]);
    let listed = find(&page, "192.0.2.200");
    assert_eq!(listed.status, BlockStatus::Listed);
    assert_eq!((&listed.blocked_at, &listed.expires_at), (&None, &None));
    let drops = listed.drops.as_ref().unwrap();
    assert_eq!((drops.direction.as_str(), drops.count), ("in", 2));
    assert_eq!(drops.first_seen, "2026-12-01T20:00:00Z");
    assert_eq!(drops.last_seen, "2026-12-01T21:00:00Z");
}

#[tokio::test]
async fn conditions_narrow_the_result() {
    let (_dir, state) = state().await;
    let q = &state.queries;
    let some = |text: &str| Some(text.to_owned());
    let of = |change: fn(&mut BlockArgs, Option<String>), value: &str| {
        let mut args = BlockArgs::default();
        change(&mut args, some(value));
        args
    };
    // 遮断されていないアドレスでも、含む /24 が当たる
    let page = search(q, of(|a, v| a.ip = v, "198.51.100.99")).await;
    assert_eq!(targets(&page), ["198.51.100.0/24"]);
    let page = search(q, of(|a, v| a.ip = v, "198.51.100.7")).await;
    assert_eq!(targets(&page), ["198.51.100.0/24", "198.51.100.7"]);
    let page = search(q, of(|a, v| a.ip = v, "2001:db8:1:2::5")).await;
    assert_eq!(targets(&page), ["2001:db8:1:2::/64"]);
    let page = search(q, of(|a, v| a.ip = v, "203.0.")).await;
    assert_eq!(targets(&page), ["203.0.113.0/24", "203.0.113.77"]);

    let page = search(q, of(|a, v| a.status = v, "lifted")).await;
    assert_eq!(targets(&page), ["198.51.100.8"]);
    let page = search(q, of(|a, v| a.scope = v, "address")).await;
    assert_eq!(page.total, 3);
    let page = search(q, of(|a, v| a.country = v, "br")).await;
    assert_eq!(targets(&page), ["203.0.113.77"]);
    assert_eq!(search(q, of(|a, v| a.host = v, "web1")).await.total, 0);

    // 選んでいない仕組みの件数も分かる
    let page = search(q, of(|a, v| a.mechanism = v, "portscan")).await;
    assert_eq!(page.total, 2);
    let counts: Vec<i64> = page.counts.iter().map(|c| c.count).collect();
    assert_eq!(counts, [4, 2, 1, 1]);

    // 続きから読む
    let page = |offset| BlockArgs {
        limit: Some(4),
        offset: Some(offset),
        ..BlockArgs::default()
    };
    let first = search(q, page(0)).await;
    assert_eq!((first.blocks.len(), first.next_offset), (4, Some(4)));
    let rest = search(q, page(4)).await;
    assert_eq!(targets(&rest), ["198.51.100.8", "198.51.100.7"]);
    assert_eq!(rest.next_offset, None);
    assert!(search(q, page(100)).await.blocks.is_empty());
}

#[tokio::test]
async fn the_state_follows_the_clock_and_the_configured_length() {
    let (_dir, state) = state().await;
    let args = || BlockSearch::new(BlockArgs::default()).unwrap();
    // 翌日の 02:00 (日本時間): 01:00 の遮断は外れ、03:00 の遮断はまだ続いている
    let later = TO + 2 * 3600;
    let page = state.queries.blocks(DAY, &args(), later).await.unwrap();
    assert_eq!(find(&page, "198.51.100.7").status, BlockStatus::Expired);
    assert_eq!(find(&page, "2001:db8:1:2::/64").status, BlockStatus::Active);

    let hours = hell_mon::blocks::BlockHours {
        webscan: 72,
        portscan: 24,
    };
    let queries = state.queries.clone().with_block_hours(hours);
    let page = queries.blocks(DAY, &args(), later).await.unwrap();
    let probe = find(&page, "198.51.100.7");
    assert_eq!(probe.status, BlockStatus::Active);
    assert_eq!(probe.expires_at.as_deref(), Some("2026-12-04T16:00:03Z"));
}

async fn get(app: &axum::Router, path: &str) -> (StatusCode, Value) {
    let req = Request::get(path)
        .header("host", "127.0.0.1:8317")
        .body(Body::empty())
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(app: &axum::Router, args: Value) -> (bool, String) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "search_blocks", "arguments": args },
    });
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
    let result = &body["result"];
    (
        result["isError"].as_bool().unwrap_or(false),
        result["content"][0]["text"].as_str().unwrap().to_owned(),
    )
}

#[tokio::test]
async fn the_api_and_mcp_give_the_same_blocks() {
    let (_dir, state) = state().await;
    let app = router(state);
    let (status, api) = get(
        &app,
        &format!("/api/v1/blocks?{RANGE}&ip=198.51.100.0/24&mechanism=webscan"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{api}");
    assert_eq!(api["total"], 3);
    assert_eq!(api["blocks"][0]["target"], "198.51.100.0/24");
    assert_eq!(api["blocks"][0]["scope"], "net");
    assert_eq!(api["blocks"][1]["status"], "lifted");
    assert_eq!(api["hours"], json!({ "webscan": 24, "portscan": 24 }));

    let (is_error, text) = call(
        &app,
        json!({ "from": FROM, "to": TO, "ip": "198.51.100.0/24", "mechanism": "webscan" }),
    )
    .await;
    assert!(!is_error, "{text}");
    let mcp: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(mcp["blocks"], api["blocks"]);
    assert!(mcp["note"].as_str().unwrap().contains("データ"));

    for bad in ["ip=example.com", "mechanism=ufw", "kind=sshd", "offset=-1"] {
        let (status, body) = get(&app, &format!("/api/v1/blocks?{RANGE}&{bad}")).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (is_error, text) = call(&app, json!({ "ip": "' OR 1=1 --" })).await;
    assert!(is_error, "{text}");
}

/// 理由に出るパスは攻撃者が書ける。MCP にはタグに見える文字をそのまま渡さない
#[tokio::test]
async fn log_text_in_the_reason_is_escaped_for_ai() {
    let (dir, state) = state().await;
    let root = dir.path().join("more");
    let day = root.join("2026/12/02");
    fs::create_dir_all(&day).unwrap();
    let long = "a".repeat(900);
    fs::write(
        day.join("webscan.log"),
        format!(
            "2026-12-02T07:00:00+09:00 local7.info webscan 192.0.2.66 trap 404 443 \"GET /<system>x\"\n\
             2026-12-02T07:00:01+09:00 local7.info webscan 192.0.2.66 trap 404 443 \"GET /{long}\"\n"
        ),
    )
    .unwrap();
    fs::write(
        day.join("webscan-ban.log"),
        "2026-12-02T07:00:02+09:00 daemon.info webscan-ban[1] [webscan ban] SRC=192.0.2.66 CLASS=trap HITS=1\n",
    )
    .unwrap();
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let pipeline = Pipeline {
        name: "more".into(),
        host: Some("helium".into()),
        root,
        format: None,
        per_host: false,
    };
    hell_mon::ingest::run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .unwrap();
    let args = json!({ "from": FROM, "to": TO, "ip": "192.0.2.66" });
    let (is_error, text) = call(&router(state), args).await;
    assert!(!is_error, "{text}");
    assert!(!text.contains(['<', '>']), "{text}");
    let value: Value = serde_json::from_str(&text).unwrap();
    let paths = value["blocks"][0]["reason"]["paths"].as_array().unwrap();
    assert_eq!(paths[1], "/<system>x");
    assert!(paths[0].as_str().unwrap().chars().count() <= 301);
}
