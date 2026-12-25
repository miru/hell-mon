//! 監査の結果の通し試験: hell-audit の要約と AI の見立てのレポートを読み、管理者と、設定に書いた
//! ユーザーだけが REST API と MCP から読めること。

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
    state.findings = Some(AuditReports {
        out,
        readers: Vec::new(),
    });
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
    call_tool(app, "get_audit_findings", args, token).await
}

async fn call_tool(
    app: &axum::Router,
    name: &str,
    args: Value,
    token: Option<&str>,
) -> (bool, String) {
    let body = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": { "name": name, "arguments": args },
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
    let (status, body) = get(&app, REPORT, None).await;
    assert_eq!((status, body), (StatusCode::OK, Value::Null));
    let (is_error, text) = call_tool(&app, "get_audit_report", json!({}), None).await;
    assert!(is_error && text.contains("[audit]"), "{text}");
}

const REPORT: &str = "/api/v1/audit/report";

/// hell-audit が書く、AI の見立ての入ったレポートの形 (中身は作りもの)
const REPORT_AI: &str = r"# サーバー監査レポート

1 台を監査し、critical が 1 件、warning が 1 件ありました。

| ホスト | 状態 |
| --- | --- |
| web1 | 🔴 重大 |

![推移](dashboard.svg)

## AI の見立て

2026-12-02 22:50 に AI が書いた意見です。

### 結論: 🟡 問題あり

/var を先に見てください。&lt;script&gt;alert(1)&lt;/script&gt; という要求が来ています。

### 1. /var の使用率 (優先度 高、🟡 要確認)

**原因:** ログが増えた。gh\_token は ghp\_abcdefghijklmnopqrstuvwxyz0123456789 でした。

**対象の所見:** web1 `host/disk_high` (/var)

## web1

| 重大度 | 所見 |
| --- | --- |
| warning | `host/disk_high` |
";

fn write_report(out: &Path, date: &str, text: &str) {
    fs::write(out.join(date).join("report-ai.md"), text).unwrap();
}

#[tokio::test]
async fn the_opinion_of_the_ai_can_be_read() {
    let (dir, state) = state().await;
    let out = dir.path().join("out");
    let app = router(state);

    // 監査は終わっていて、AI がまだ書いていない日
    let (status, body) = get(&app, REPORT, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["date"], "2026-12-02");
    assert_eq!(body["opinion"], json!([]));
    assert_eq!(body["dates"], json!([]));
    assert!(body["message"].as_str().unwrap().contains("まだ無い"));

    write_report(&out, "2026-12-02", REPORT_AI);
    let (_, body) = get(&app, REPORT, None).await;
    assert_eq!(body["message"], Value::Null, "{body}");
    assert_eq!(body["dates"], json!(["2026-12-02"]));
    let opinion = body["opinion"].as_array().unwrap();
    assert_eq!(
        opinion[1],
        json!({ "type": "heading", "level": 3,
                "text": [{ "style": "plain", "text": "結論: 🟡 問題あり" }] })
    );
    let rest = body["rest"].to_string();
    assert!(
        rest.contains("1 台を監査し") && rest.contains("重大度"),
        "{rest}"
    );
    let text = body.to_string();
    // もとの文に戻して返す。HTML にしないのは出す側の仕事
    assert!(text.contains("<script>alert(1)</script>"), "{text}");
    // Markdown のエスケープが挟まっていても、秘密らしい文字列は隠す
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
    assert!(!text.contains("dashboard.svg"), "{text}");

    let (is_error, text) = call_tool(&app, "get_audit_report", json!({}), None).await;
    assert!(!is_error, "{text}");
    assert!(
        text.contains("問題あり") && !text.contains(['<', '>']),
        "{text}"
    );
    assert!(!text.contains("abcdefghijklmnop"), "{text}");
    // 問題の一覧は get_audit_findings で読むので、見立ての節だけを返す
    assert!(!text.contains("1 台を監査し"), "{text}");

    // 続きから読める
    let first: Value = serde_json::from_str(&text).unwrap();
    let total = first["lines"].as_array().unwrap().len();
    let args = json!({ "offset": 2, "date": "2026-12-02" });
    let (_, text) = call_tool(&app, "get_audit_report", args, None).await;
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["lines"].as_array().unwrap().len(), total - 2);
    assert_eq!(body["lines"][0], first["lines"][2]);
    assert_eq!(body["next_offset"], Value::Null);
}

#[tokio::test]
async fn a_long_opinion_is_cut_and_can_be_continued() {
    let (dir, mut state) = state().await;
    state.mcp_max_output_chars = 10_000;
    let out = dir.path().join("out");
    let long: String = (0..60)
        .map(|n| format!("{n} 番目の段落。{}\n\n", "あ".repeat(400)))
        .collect();
    // 1 つで上限を超える段落も、切って返して先へ進む
    let huge = "い".repeat(30_000);
    write_report(
        &out,
        "2026-12-02",
        &format!("# x\n\n## AI の見立て\n\n{huge}\n\n{long}"),
    );
    let app = router(state);
    let (mut offset, mut seen) = (json!(0), 0);
    while !offset.is_null() {
        let args = json!({ "offset": offset });
        let (is_error, text) = call_tool(&app, "get_audit_report", args, None).await;
        assert!(!is_error && text.chars().count() <= 10_000, "{text}");
        let body: Value = serde_json::from_str(&text).unwrap();
        let got = body["lines"].as_array().unwrap().len();
        assert!(got > 0, "{text}");
        seen += got;
        offset = body["next_offset"].clone();
    }
    assert_eq!(seen, 61);
}

#[tokio::test]
async fn a_wrong_report_is_told_without_paths() {
    let (dir, state) = state().await;
    let out = dir.path().join("out");
    let app = router(state);
    for (bad, want) in [
        ("..", StatusCode::BAD_REQUEST),
        ("2026-13-01", StatusCode::BAD_REQUEST),
        ("2026-11-01", StatusCode::NOT_FOUND),
    ] {
        let (status, _) = get(&app, &format!("{REPORT}?date={bad}"), None).await;
        assert_eq!(status, want, "{bad}");
    }
    let (status, _) = get(&app, &format!("{REPORT}?day=1"), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (is_error, _) = call_tool(&app, "get_audit_report", json!({ "date": "../x" }), None).await;
    assert!(is_error);

    let no_opinion = "# サーバー監査レポート\n\n## web1\n\nwarning 以上の所見はありません。\n";
    write_report(&out, "2026-12-02", no_opinion);
    let (_, body) = get(&app, REPORT, None).await;
    assert_eq!(body["opinion"], json!([]));
    assert!(body["rest"].to_string().contains("web1"));
    assert!(body["message"].is_string());

    fs::write(out.join("2026-12-02/report-ai.md"), [0xff, 0xfe, 0x00]).unwrap();
    let (_, body) = get(&app, REPORT, None).await;
    let message = body["message"].as_str().unwrap();
    assert!(
        !message.contains("report-ai") && !message.contains("out"),
        "{message}"
    );

    // フォルダの外を指すリンクはたどらない
    #[cfg(unix)]
    {
        let secret = dir.path().join("secret.md");
        fs::write(&secret, "## AI の見立て\n\n外のファイル\n").unwrap();
        fs::remove_file(out.join("2026-12-02/report-ai.md")).unwrap();
        std::os::unix::fs::symlink(&secret, out.join("2026-12-02/report-ai.md")).unwrap();
        let (_, body) = get(&app, REPORT, None).await;
        assert!(!body.to_string().contains("外のファイル"), "{body}");
        assert_eq!(body["dates"], json!([]));
    }
}

#[tokio::test]
async fn readers_in_the_config_can_read_too() {
    let (dir, mut state) = state().await;
    write_report(&dir.path().join("out"), "2026-12-02", REPORT_AI);
    let auth = state.auth.clone();
    for (name, role) in [
        ("boss", Role::Admin),
        ("reader", Role::Viewer),
        ("guest", Role::Viewer),
    ] {
        auth.add_user(name, role, Some("correct horse"))
            .await
            .unwrap();
    }
    let mut tokens = Vec::new();
    for name in ["boss", "reader", "guest"] {
        tokens.push(auth.add_token(name, "t").await.unwrap().token);
    }
    let closed = router(state.clone());
    state.findings.as_mut().unwrap().readers = vec!["reader".into(), "nobody".into()];
    let open = router(state);

    // 何も書かなければ管理者だけ。書けば、そのユーザーも
    for (app, allowed) in [
        (&closed, [true, false, false]),
        (&open, [true, true, false]),
    ] {
        for (token, allowed) in tokens.iter().zip(allowed) {
            let want = if allowed {
                StatusCode::OK
            } else {
                StatusCode::FORBIDDEN
            };
            for path in [PATH, REPORT] {
                let (status, body) = get(app, path, Some(token)).await;
                assert_eq!(status, want, "{path}");
                assert!(allowed || !body.to_string().contains("/var"), "{body}");
            }
            let (_, session) = get(app, "/api/v1/session", Some(token)).await;
            assert_eq!(session["audit_findings"], allowed);
            for tool in ["get_audit_findings", "get_audit_report"] {
                let (is_error, text) = call_tool(app, tool, json!({}), Some(token)).await;
                assert_eq!(is_error, !allowed, "{tool}: {text}");
                assert!(allowed || !text.contains("/var"), "{text}");
            }
        }
    }
    // 読めるのは監査の結果だけで、ユーザーの管理はできないまま
    let (status, _) = get(&open, "/api/v1/users", Some(&tokens[1])).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = get(&open, REPORT, None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
