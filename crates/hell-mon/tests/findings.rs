//! 監査の結果の通し試験: hell-audit の要約を読み、管理者だけが REST API と MCP から読めること。

mod common;

use std::fs;
use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hell_mon::auth::Role;
use hell_mon::findings::AuditReports;
use hell_mon::web::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

fn finding(id: &str, module: &str, severity: &str, message: &str) -> Value {
    json!({
        "id": id, "host": "web1", "module": module, "code": "x", "severity": severity,
        "subject": "/var", "message": message, "change": "new",
    })
}

fn summary(findings: Vec<Value>) -> Value {
    json!({
        "schema": 1,
        "generated_at": "2026-12-02T22:30:00Z",
        "hosts": [
            {
                "name": "web1", "state": "critical", "os": "Ubuntu 26.04",
                "last_report": "2026-12-02T21:15:00Z", "cve_checked_at": null,
                "findings": findings,
                "resolved": [finding("r1", "host", "warning", "直ったもの")],
            },
            {
                "name": "db1", "state": "ok", "os": null, "last_report": null,
                "cve_checked_at": null, "findings": [], "resolved": [],
            },
        ],
    })
}

fn write(out: &Path, date: &str, text: &str) {
    fs::create_dir_all(out.join(date)).unwrap();
    fs::write(out.join(date).join("summary.json"), text).unwrap();
}

/// 2 日分の結果がある状態。フォルダには、日付でないものと、結果がまだ無い日もある
async fn state() -> (tempfile::TempDir, AppState) {
    let (dir, mut state) = common::state().await;
    let out = dir.path().join("out");
    write(&out, "2026-12-01", &summary(vec![]).to_string());
    let mut accepted = finding("a1", "sshd", "info", "分かっている問題");
    accepted["acknowledged"] =
        json!({ "severity": "warning", "reason": "社内だけ", "until": "2027-03-01" });
    write(
        &out,
        "2026-12-02",
        &summary(vec![
            finding("w1", "host", "warning", "容量が 86%"),
            accepted,
            finding(
                "c1",
                "ports",
                "critical",
                "password=hunter2hunter2 <b>が外から届く",
            ),
        ])
        .to_string(),
    );
    write(&out, "latest", "{}");
    fs::create_dir_all(out.join("2026-12-03")).unwrap();
    state.findings = Some(AuditReports { out });
    (dir, state)
}

async fn get(app: &axum::Router, path: &str, token: Option<&str>) -> (StatusCode, Value) {
    let mut req = Request::get(path).header("host", "127.0.0.1:8317");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(app: &axum::Router, args: Value, token: Option<&str>) -> (bool, String) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": "get_audit_findings", "arguments": args },
    });
    let mut req = Request::post("/mcp")
        .header("host", "127.0.0.1:8317")
        .header("content-type", "application/json")
        .header("accept", "application/json, text/event-stream")
        .header("mcp-protocol-version", "2025-06-18");
    if let Some(token) = token {
        req = req.header("authorization", format!("Bearer {token}"));
    }
    let res = app
        .clone()
        .oneshot(req.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    let result = &body["result"];
    (
        result["isError"] == true,
        result["content"][0]["text"].as_str().unwrap().to_owned(),
    )
}

const PATH: &str = "/api/v1/audit/findings";

#[tokio::test]
async fn the_newest_result_is_shown_with_the_heavy_ones_first() {
    let (_dir, state) = state().await;
    let app = router(state);
    let (status, body) = get(&app, PATH, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    // まだ結果の無い 12/3 と、日付でないフォルダは出ない
    assert_eq!(body["dates"], json!(["2026-12-02", "2026-12-01"]));
    assert_eq!(body["date"], "2026-12-02");
    assert_eq!(body["message"], Value::Null);
    assert_eq!(body["generated_at"], "2026-12-02T22:30:00Z");
    let web1 = &body["hosts"][0];
    assert_eq!(
        (&web1["name"], &web1["state"]),
        (&json!("web1"), &json!("critical"))
    );
    let ids: Vec<&str> = web1["findings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, ["c1", "w1", "a1"]);
    assert_eq!(web1["findings"][2]["acknowledged"]["reason"], "社内だけ");
    assert_eq!(web1["findings"][0]["change"], "new");
    assert_eq!(web1["resolved"][0]["id"], "r1");
    // 秘密らしい文字列は、ログと同じように隠す
    let message = web1["findings"][0]["message"].as_str().unwrap();
    assert!(!message.contains("hunter2"), "{message}");

    let (_, old) = get(&app, &format!("{PATH}?date=2026-12-01"), None).await;
    assert_eq!(old["date"], "2026-12-01");
    assert_eq!(old["hosts"][0]["findings"], json!([]));
}

#[tokio::test]
async fn a_wrong_date_or_file_is_told_without_paths() {
    let (dir, state) = state().await;
    let app = router(state);
    for bad in ["..", "2026-12-1", "2026-13-01", "latest", "..%2F..%2Fetc"] {
        let (status, body) = get(&app, &format!("{PATH}?date={bad}"), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
    let (status, _) = get(&app, &format!("{PATH}?day=2026-12-01"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get(&app, &format!("{PATH}?date=2026-11-01"), None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let out = dir.path().join("out");
    let newer = json!({ "schema": 2, "generated_at": "", "hosts": [] }).to_string();
    for wrong in ["{", newer.as_str()] {
        write(&out, "2026-12-04", wrong);
        let (status, body) = get(&app, PATH, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["date"], "2026-12-04");
        assert_eq!(body["hosts"], json!([]));
        let message = body["message"].as_str().unwrap();
        assert!(
            !message.contains("summary.json") && !message.contains("out"),
            "{message}"
        );
    }

    // フォルダの外を指すリンクはたどらない
    #[cfg(unix)]
    {
        let secret = dir.path().join("secret.json");
        fs::write(&secret, summary(vec![]).to_string()).unwrap();
        fs::create_dir_all(out.join("2026-12-05")).unwrap();
        std::os::unix::fs::symlink(&secret, out.join("2026-12-05/summary.json")).unwrap();
        std::os::unix::fs::symlink(out.join("2026-12-01"), out.join("2026-12-06")).unwrap();
        let (_, body) = get(&app, PATH, None).await;
        assert_eq!(body["dates"][0], "2026-12-04");
    }

    fs::remove_dir_all(&out).unwrap();
    let (status, body) = get(&app, PATH, None).await;
    assert_eq!((status, &body["dates"]), (StatusCode::OK, &json!([])));
    assert!(body["message"].is_string());
}

#[tokio::test]
async fn only_admins_can_read_the_findings() {
    let (_dir, state) = state().await;
    let auth = state.auth.clone();
    auth.add_user("boss", Role::Admin, Some("correct horse"))
        .await
        .unwrap();
    auth.add_user("guest", Role::Viewer, Some("correct horse"))
        .await
        .unwrap();
    let admin = auth.add_token("boss", "t").await.unwrap().token;
    let viewer = auth.add_token("guest", "t").await.unwrap().token;
    let app = router(state);

    let (status, _) = get(&app, PATH, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, body) = get(&app, PATH, Some(&viewer)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(!body.to_string().contains("容量"));
    // 日付があるかどうかも教えない
    let (status, _) = get(&app, &format!("{PATH}?date=2026-11-01"), Some(&viewer)).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&app, PATH, Some(&admin)).await;
    assert_eq!(status, StatusCode::OK);

    // 画面は、読める人にだけ入口を出す
    for (token, shown) in [(None, false), (Some(&viewer), false), (Some(&admin), true)] {
        let (_, session) = get(&app, "/api/v1/session", token.map(String::as_str)).await;
        assert_eq!(session["audit_findings"], shown);
    }

    let (is_error, text) = call(&app, json!({}), Some(&viewer)).await;
    assert!(is_error && !text.contains("容量"), "{text}");
    let (is_error, text) = call(&app, json!({}), Some(&admin)).await;
    assert!(!is_error && text.contains("容量"), "{text}");
}

#[tokio::test]
async fn mcp_can_narrow_the_findings() {
    let (_dir, state) = state().await;
    let mut without = state.clone();
    without.findings = None;
    let app = router(state);
    let ids = |text: &str| -> Vec<String> {
        let body: Value = serde_json::from_str(text).unwrap();
        let findings = body["findings"].as_array().unwrap().iter();
        findings
            .map(|f| f["id"].as_str().unwrap().to_owned())
            .collect()
    };
    // 既定は warning 以上
    let (is_error, text) = call(&app, json!({}), None).await;
    assert!(!is_error, "{text}");
    assert_eq!(ids(&text), ["c1", "w1"]);
    assert!(!text.contains(['<', '>']), "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["date"], "2026-12-02");
    assert_eq!(
        body["hosts"][0]["counts"],
        json!({ "critical": 1, "warning": 1, "info": 1 })
    );
    assert_eq!(body["findings"][0]["host"], "web1");

    let (_, text) = call(&app, json!({ "severity": "info" }), None).await;
    assert_eq!(ids(&text), ["c1", "w1", "a1"]);
    let (_, text) = call(&app, json!({ "severity": "critical" }), None).await;
    assert_eq!(ids(&text), ["c1"]);
    let (_, text) = call(&app, json!({ "host": "db1", "severity": "info" }), None).await;
    assert!(ids(&text).is_empty());
    let page = json!({ "severity": "info", "limit": 2 });
    let (_, text) = call(&app, page, None).await;
    assert_eq!(ids(&text), ["c1", "w1"]);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(
        (&body["total"], &body["next_offset"]),
        (&json!(3), &json!(2))
    );
    let (_, text) = call(&app, json!({ "severity": "info", "offset": 2 }), None).await;
    assert_eq!(ids(&text), ["a1"]);
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["next_offset"], Value::Null);
    for bad in [
        json!({ "severity": "high" }),
        json!({ "limit": 0 }),
        json!({ "offset": -1 }),
        json!({ "date": "../x" }),
        json!({ "host": "nobody" }),
    ] {
        let (is_error, text) = call(&app, bad, None).await;
        assert!(is_error, "{text}");
    }

    // 設定に無ければ、API は null、MCP は使えないと答える
    let app = router(without);
    let (status, body) = get(&app, PATH, None).await;
    assert_eq!((status, body), (StatusCode::OK, Value::Null));
    let (is_error, text) = call(&app, json!({}), None).await;
    assert!(is_error && text.contains("[audit]"), "{text}");
}
