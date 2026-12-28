//! API の通し試験: ログを取り込み、画面が使う入口から読めること。

mod common;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hell_mon::auth::Role;
use hell_mon::web::router;
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

const RANGE: &str = "from=1796137200&to=1796223600";

async fn app() -> (tempfile::TempDir, axum::Router) {
    let (dir, state) = common::state().await;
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

    assert_eq!(
        body["hosts"],
        serde_json::json!([{ "host": "helium", "count": 8, "previous": 0 }])
    );

    // 絞り込みは要約にも効く
    let body = get(&app, &format!("/api/v1/summary?{RANGE}&src_ip=203.0.113.5")).await;
    assert_eq!(body["total"], 3);
    let body = get(&app, &format!("/api/v1/summary?{RANGE}&host=web1")).await;
    assert_eq!(body["total"], 0);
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
    assert_eq!(
        ids,
        [
            "firewall",
            "sshd",
            "sudo",
            "nginx_access",
            "apache_access",
            "modsecurity",
            "selinux",
            "apparmor",
            "webscan",
            "webscan_ban",
            "portscan_ban",
            "fortigate",
            "arista-eos"
        ]
    );
    assert_eq!(sources["pipelines"][0]["pipeline"], "helium");
    assert_eq!(sources["pipelines"][0]["files"], 4);
    assert_eq!(sources["geoip"]["kind"], "table");
    assert_eq!(sources["asn"]["kind"], "table");
    assert_eq!(sources["hosts"][0]["host"], "helium");

    let hosts = get(&app, "/api/v1/hosts").await;
    assert_eq!(
        hosts,
        serde_json::json!([{
            "host": "helium",
            "events": 8,
            "first_seen": "2026-12-01T18:14:15Z",
            "last_seen": "2026-12-02T01:00:02Z",
        }])
    );
    let by_host = get(&app, &format!("/api/v1/aggregate?{RANGE}&group_by=host")).await;
    assert_eq!(by_host["table"], "rollup_1m");
    assert_eq!(by_host["rows"][0]["keys"][0], "helium");
}

/// イベントの時刻は送り元が決める。先の時刻の行を 1 つ送っておくだけで、ログが止まったことを
/// 隠せてはいけない
#[tokio::test]
async fn an_event_from_the_future_does_not_hide_a_silent_host() {
    let (dir, state) = common::state().await;
    let store = hell_mon::store::SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO events (ts, source, kind, severity, host, attrs, raw) \
         SELECT ?, source, kind, severity, host, attrs, raw FROM events LIMIT 1",
    )
    .bind(4_000_000_000_000_i64)
    .execute(store.pool())
    .await
    .unwrap();
    let app = router(state);
    let hosts = get(&app, "/api/v1/hosts").await;
    assert_eq!(hosts[0]["last_seen"], "2026-12-02T01:00:02Z");
    let summary = get(&app, &format!("/api/v1/summary?{RANGE}")).await;
    assert_eq!(summary["last_event_ts"], "2026-12-02T01:00:02Z");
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

/// `filter` の式を URL に入れる (空白や記号をエスケープする)
fn filter(expr: &str) -> String {
    let mut out = String::from("filter=");
    for b in expr.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.:*".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn filter_expressions_select_the_same_rows_from_either_table() {
    let (_dir, app) = app().await;
    let total = |expr: &str| {
        let app = app.clone();
        let path = format!("/api/v1/aggregate?{RANGE}&{}", filter(expr));
        async move {
            let body = get(&app, &path).await;
            let value = body["rows"][0]["value"].as_i64().unwrap_or(0);
            (body["table"].as_str().unwrap().to_owned(), value)
        }
    };
    let rollup = |n: i64| ("rollup_1m".to_owned(), n);
    let events = |n: i64| ("events".to_owned(), n);

    assert_eq!(total("kind:firewall").await, rollup(3));
    assert_eq!(total("kind:firewall AND action:drop").await, rollup(2));
    assert_eq!(total("kind:firewall action:!drop").await, rollup(1));
    assert_eq!(total("kind:sshd OR kind:sudo").await, rollup(3));
    assert_eq!(total("NOT (kind:sshd OR kind:sudo)").await, rollup(5));
    assert_eq!(total("src_ip:203.0.113.*").await, rollup(5));
    assert_eq!(total("src_ip:!203.0.113.*").await, rollup(3));
    assert_eq!(total("dst_port:<1024").await, rollup(2));
    assert_eq!(total("dst_port:>=1024").await, rollup(1));
    // 宛先ポートが無い行は「22 ではない」側。事前集計 (-1) でも events (NULL) でも同じ
    assert_eq!(total("dst_port:!22").await, rollup(7));
    assert_eq!(total("NOT dst_port:<1024").await, rollup(6));

    // 事前集計に無い項目が 1 つでも入ると events を読む。数は変わらない
    assert_eq!(total("dst_port:!22 source:helium").await, events(7));
    assert_eq!(
        total("NOT dst_port:<1024 severity:!nothing").await,
        events(6)
    );
    // ホストは事前集計にある
    assert_eq!(total("src_ip:!203.0.113.* host:helium").await, rollup(3));
    assert_eq!(total("action:!drop host:helium").await, rollup(6));
    assert_eq!(total("host:!helium").await, rollup(0));
    assert_eq!(total("dst_ip:198.51.100.20").await, events(3));
    assert_eq!(total("src_port:>51234").await, events(1));

    assert_eq!(total("attr.status:404").await, events(1));
    assert_eq!(total("attr.status:>=400").await, events(1));
    assert_eq!(total("attr.status:<400").await, events(1));
    assert_eq!(total("attr.status:!404").await, events(7));
    assert_eq!(total("attr.path:/wp-*").await, events(1));
    assert_eq!(total("attr.user:root OR attr.user:admin").await, events(2));
    // 文字列の項目は、数との大小では当たらない
    assert_eq!(total("attr.user:>0").await, events(0));
    assert_eq!(total(r#"raw:"Failed password""#).await, events(1));
    assert_eq!(
        total(r#"kind:sshd raw:!"Failed password""#).await,
        events(1)
    );

    // 項目ごとの指定と式は、両方を満たすものが残る
    let body = get(
        &app,
        &format!(
            "/api/v1/events?{RANGE}&kind=firewall&{}",
            filter("dst_port:22")
        ),
    )
    .await;
    assert_eq!(body["events"].as_array().unwrap().len(), 1);
    assert_eq!(body["events"][0]["dst_port"], 22);
    let body = get(
        &app,
        &format!(
            "/api/v1/summary?{RANGE}&{}",
            filter("kind:sshd OR kind:sudo")
        ),
    )
    .await;
    assert_eq!(body["total"], 3);

    // SQL を壊そうとする値は、ただの文字列として比べられる
    assert_eq!(total(r#"kind:"x' OR '1'='1""#).await, rollup(0));
    assert_eq!(total(r#"raw:"') OR 1=1 --""#).await, events(0));

    for bad in ["action:", "nope:1", "dst_port:ssh", "(kind:sshd", "drop"] {
        let path = format!("/api/v1/events?{RANGE}&{}", filter(bad));
        let (status, body) = get_from(&app, "127.0.0.1:8317", &path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}: {body}");
    }
}

async fn send(app: &axum::Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

fn request(method: &str, path: &str) -> axum::http::request::Builder {
    Request::builder()
        .method(method)
        .uri(path)
        .header("host", "127.0.0.1:8317")
}

#[tokio::test]
async fn data_needs_a_login_or_token_once_a_user_exists() {
    let (_dir, state) = common::state().await;
    state
        .auth
        .add_user("miru", Role::Admin, Some("correct horse"))
        .await
        .unwrap();
    let token = state.auth.add_token("miru", "script").await.unwrap().token;
    let app = router(state);

    // データを返す入口はどれも断る
    for path in [
        "/api/v1/summary",
        "/api/v1/aggregate",
        "/api/v1/blocks",
        "/api/v1/geo/map",
        "/api/v1/geo/lookup",
        "/api/v1/reputation",
        "/api/v1/entities/ip/{ip}/reputation",
        "/api/v1/events",
        "/api/v1/events/1",
        "/api/v1/entities/ip/203.0.113.5",
        "/api/v1/sources",
        "/api/v1/hosts",
        "/api/v1/arrival",
        "/api/v1/audit",
        "/api/v1/audit/findings",
        "/api/v1/stream",
        "/api/v1/account",
        "/api/v1/users",
    ] {
        let res = send(&app, request("GET", path).body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED, "{path}");
        assert!(res.headers()["www-authenticate"]
            .to_str()
            .unwrap()
            .starts_with("Bearer"));
    }
    let with = |value: String, path: &'static str| {
        let app = app.clone();
        async move {
            let req = request("GET", path)
                .header("authorization", value)
                .body(Body::empty())
                .unwrap();
            send(&app, req).await.status()
        }
    };
    let sources = "/api/v1/sources";
    assert_eq!(
        with(format!("Bearer {token}"), sources).await,
        StatusCode::OK
    );
    assert_eq!(
        with(format!("bearer {token}"), sources).await,
        StatusCode::OK
    );
    assert_eq!(
        with(format!("Bearer {token}x"), sources).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        with(format!("Basic {token}"), sources).await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        with("Bearer ".into(), sources).await,
        StatusCode::UNAUTHORIZED
    );
    // トークンではアカウントを触れない (漏れても、パスワードやほかのトークンは変えられない)
    assert_eq!(
        with(format!("Bearer {token}"), "/api/v1/account/tokens").await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        with(format!("Bearer {token}"), "/api/v1/users").await,
        StatusCode::FORBIDDEN
    );

    // 文書と画面は認証なしで読める
    for path in ["/api/v1/openapi.json", "/api/v1/session"] {
        let res = send(&app, request("GET", path).body(Body::empty()).unwrap()).await;
        assert_eq!(res.status(), StatusCode::OK, "{path}");
    }
    let body = get(&app, "/api/v1/session").await;
    assert_eq!(body["auth_required"], true);
    assert_eq!(body["authenticated"], false);
    assert_eq!(body["user"], Value::Null);

    // 画面はユーザー名とパスワードをクッキーに引き換える
    let login = |username: &'static str, password: &'static str| {
        let app = app.clone();
        async move {
            let req = request("POST", "/api/v1/session")
                .header("content-type", "application/json")
                .body(Body::from(
                    serde_json::json!({ "username": username, "password": password }).to_string(),
                ))
                .unwrap();
            send(&app, req).await
        }
    };
    assert_eq!(
        login("miru", "wrong password").await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        login("nobody", "correct horse").await.status(),
        StatusCode::UNAUTHORIZED
    );
    // 前の版の形 (トークン) は断る
    let req = request("POST", "/api/v1/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "token": token }).to_string(),
        ))
        .unwrap();
    assert_eq!(send(&app, req).await.status(), StatusCode::BAD_REQUEST);

    let res = login("miru", "correct horse").await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let set_cookie = res.headers()["set-cookie"].to_str().unwrap().to_owned();
    assert!(set_cookie.contains("HttpOnly") && set_cookie.contains("SameSite=Strict"));
    let cookie = set_cookie.split(';').next().unwrap().to_owned();

    let with_cookie = |method: &'static str, path: &'static str| {
        let app = app.clone();
        let cookie = format!("theme=dark; {cookie}");
        async move {
            let req = request(method, path)
                .header("cookie", cookie)
                .body(Body::empty())
                .unwrap();
            send(&app, req).await.status()
        }
    };
    assert_eq!(with_cookie("GET", "/api/v1/summary").await, StatusCode::OK);
    assert_eq!(with_cookie("GET", "/api/v1/account").await, StatusCode::OK);
    assert_eq!(
        with_cookie("DELETE", "/api/v1/session").await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        with_cookie("GET", "/api/v1/summary").await,
        StatusCode::UNAUTHORIZED
    );
}

/// ログインして、クッキーを返す
async fn log_in(app: &axum::Router, username: &str, password: &str) -> String {
    let req = request("POST", "/api/v1/session")
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::json!({ "username": username, "password": password }).to_string(),
        ))
        .unwrap();
    let res = send(app, req).await;
    assert_eq!(res.status(), StatusCode::NO_CONTENT, "{username}");
    let set_cookie = res.headers()["set-cookie"].to_str().unwrap();
    set_cookie.split(';').next().unwrap().to_owned()
}

/// `from` からのログイン
async fn try_log_in(app: &axum::Router, from: &str, password: &str) -> axum::response::Response {
    let mut req = request("POST", "/api/v1/session")
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "username": "miru", "password": password }).to_string(),
        ))
        .unwrap();
    let from: std::net::SocketAddr = from.parse().unwrap();
    req.extensions_mut()
        .insert(axum::extract::ConnectInfo(from));
    send(app, req).await
}

/// パスワードの総当たり。間違え続けた送信元だけを止め、ユーザーは締め出さない
#[tokio::test]
async fn guessing_passwords_is_stopped_by_address() {
    let (_dir, state) = common::state().await;
    state
        .auth
        .add_user("miru", Role::Admin, Some("correct horse"))
        .await
        .unwrap();
    let app = router(state);
    // 正しいパスワードは数えない
    let ok = try_log_in(&app, "[2001:db8::1]:1000", "correct horse").await;
    assert_eq!(ok.status(), StatusCode::NO_CONTENT);
    // 並べて送っても、試せる数は変わらない
    let tries = (0..14).map(|n| {
        let app = app.clone();
        async move {
            let from = format!("[2001:db8::{n}]:1000");
            try_log_in(&app, &from, "wrong password").await.status()
        }
    });
    let answers = futures_util::future::join_all(tries).await;
    let count = |status| answers.iter().filter(|s| **s == status).count();
    assert_eq!(count(StatusCode::UNAUTHORIZED), 10, "{answers:?}");
    assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), 4, "{answers:?}");

    let refused = try_log_in(&app, "[2001:db8::99]:1000", "correct horse").await;
    assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
    let wait: u64 = refused.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=300).contains(&wait), "{wait}");
    let other = try_log_in(&app, "192.0.2.1:1000", "correct horse").await;
    assert_eq!(other.status(), StatusCode::NO_CONTENT);
}

/// 盗んだセッションで、いまのパスワードを当てることもできない
#[tokio::test]
async fn guessing_the_current_password_is_stopped_too() {
    let (_dir, state) = common::state().await;
    state
        .auth
        .add_user("miru", Role::Viewer, Some("correct horse"))
        .await
        .unwrap();
    let app = router(state);
    let cookie = log_in(&app, "miru", "correct horse").await;
    let change = json!({ "current": "wrong password", "new": "another horse" });
    let path = "/api/v1/account/password";
    for _ in 0..10 {
        let (status, _) = call(&app, &cookie, "PUT", path, Some(change.clone())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, _) = call(&app, &cookie, "PUT", path, Some(change)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
}

/// 開いたままの新着の流れは、ログアウト、トークンの削除、最初のユーザーの追加で終わる
#[tokio::test]
async fn streams_end_with_the_login() {
    let (_dir, state) = common::state().await;
    let auth = state.auth.clone();
    let app = router(state);
    let open = |name: &'static str, value: String| {
        let app = app.clone();
        async move {
            let req = request("GET", "/api/v1/stream")
                .header(name, value)
                .body(Body::empty())
                .unwrap();
            let res = send(&app, req).await;
            assert_eq!(res.status(), StatusCode::OK);
            res.into_body()
        }
    };
    let ends = |body: Body| tokio::time::timeout(std::time::Duration::from_secs(5), body.collect());

    let nobody = open("x-none", String::new()).await;
    auth.add_user("miru", Role::Admin, Some("correct horse"))
        .await
        .unwrap();
    assert!(ends(nobody).await.is_ok(), "ユーザーを作る前から開いていた");

    let cookie = log_in(&app, "miru", "correct horse").await;
    let token = auth.add_token("miru", "script").await.unwrap();
    let by_cookie = open("cookie", cookie.clone()).await;
    let by_token = open("authorization", format!("Bearer {}", token.token)).await;
    let mut kept = open("authorization", format!("Bearer {}", token.token)).await;
    // 認証が続くあいだは終わらない
    let wait = std::time::Duration::from_millis(2500);
    assert!(tokio::time::timeout(wait, kept.frame()).await.is_err());

    let (status, _) = call(&app, &cookie, "DELETE", "/api/v1/session", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(ends(by_cookie).await.is_ok(), "ログアウトした");
    auth.remove_token("miru", token.id).await.unwrap();
    assert!(ends(by_token).await.is_ok(), "トークンを消した");
}

/// ほかのページから、利用者のブラウザを使って API を呼べない。認証なしで動いているときと、
/// 同じマシンの別のポートのページ (same-site なので、クッキーが付く) のため
#[tokio::test]
async fn other_pages_cannot_call_the_api() {
    let (_dir, app) = app().await;
    let send = |method: &'static str, path: &'static str, site: &str, mode: &str, dest: &str| {
        let req = request(method, path)
            .header("sec-fetch-site", site)
            .header("sec-fetch-mode", mode)
            .header("sec-fetch-dest", dest)
            .body(Body::empty())
            .unwrap();
        let app = app.clone();
        async move { send(&app, req).await.status() }
    };
    let path = "/api/v1/summary";
    for site in ["cross-site", "same-site"] {
        for (method, path) in [
            ("GET", path),
            ("DELETE", "/api/v1/session"),
            ("POST", "/mcp"),
        ] {
            let status = send(method, path, site, "no-cors", "empty").await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} {site}");
        }
        let frame = send("GET", path, site, "navigate", "iframe").await;
        assert_eq!(frame, StatusCode::FORBIDDEN);
        let form = send("POST", "/api/v1/session", site, "navigate", "document").await;
        assert_eq!(form, StatusCode::FORBIDDEN);
        // リンクで開くのと、画面のファイルは止めない
        let link = send("GET", path, site, "navigate", "document").await;
        assert_eq!(link, StatusCode::OK);
        let page = send("GET", "/", site, "navigate", "document").await;
        assert_ne!(page, StatusCode::FORBIDDEN);
    }
    for site in ["same-origin", "none"] {
        let status = send("GET", path, site, "cors", "empty").await;
        assert_eq!(status, StatusCode::OK, "{site}");
    }
}

/// どの応答も枠に入れられず、ログの中身はブラウザにも途中のキャッシュにも残らない
#[tokio::test]
async fn every_answer_carries_the_safety_headers() {
    let (_dir, app) = app().await;
    for (host, path) in [
        ("127.0.0.1:8317", "/api/v1/summary"),
        ("127.0.0.1:8317", "/api/v1/nothing"),
        ("127.0.0.1:8317", "/"),
        ("evil.example", "/api/v1/summary"),
    ] {
        let req = Request::get(path).header("host", host).body(Body::empty());
        let res = send(&app, req.unwrap()).await;
        let header = |name: &str| res.headers().get(name).map(|v| v.to_str().unwrap());
        assert_eq!(header("x-frame-options"), Some("DENY"), "{host}{path}");
        assert_eq!(header("x-content-type-options"), Some("nosniff"));
        let csp = header("content-security-policy").unwrap_or_default();
        assert!(csp.contains("frame-ancestors 'none'"), "{host}{path}");
        if path.starts_with("/api") {
            assert_eq!(header("cache-control"), Some("no-store"), "{host}{path}");
        }
    }
}

/// クッキーを付けて呼び、ステータスと本文を返す
async fn call(
    app: &axum::Router,
    cookie: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let req = request(method, path).header("cookie", cookie);
    let req = match body {
        Some(b) => req
            .header("content-type", "application/json")
            .body(Body::from(b.to_string())),
        None => req.body(Body::empty()),
    }
    .unwrap();
    let res = send(app, req).await;
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
async fn users_manage_their_tokens_and_admins_manage_users() {
    let (_dir, state) = common::state().await;
    state
        .auth
        .add_user("miru", Role::Admin, Some("correct horse"))
        .await
        .unwrap();
    let app = router(state);
    let admin = log_in(&app, "miru", "correct horse").await;

    let (status, me) = call(&app, &admin, "GET", "/api/v1/session", None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(me["user"], json!({ "name": "miru", "role": "admin" }));

    // 管理者が閲覧者を作る
    let (status, made) = call(
        &app,
        &admin,
        "POST",
        "/api/v1/users",
        Some(json!({ "name": "guest", "role": "viewer", "password": "guest password" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert_eq!(made["role"], "viewer");
    let (status, _) = call(
        &app,
        &admin,
        "POST",
        "/api/v1/users",
        Some(json!({ "name": "guest", "role": "viewer", "password": "guest password" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(
        &app,
        &admin,
        "POST",
        "/api/v1/users",
        Some(json!({ "name": "short", "role": "viewer", "password": "1234" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 閲覧者は自分のトークンを作り、データを読める。ユーザーの管理はできない
    let guest = log_in(&app, "guest", "guest password").await;
    let (status, _) = call(&app, &guest, "GET", "/api/v1/users", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, token) = call(
        &app,
        &guest,
        "POST",
        "/api/v1/account/tokens",
        Some(json!({ "name": "mcp" })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let secret = token["token"].as_str().unwrap().to_owned();
    let bearer = |secret: String| {
        let app = app.clone();
        async move {
            let req = request("GET", "/api/v1/sources")
                .header("authorization", format!("Bearer {secret}"))
                .body(Body::empty())
                .unwrap();
            send(&app, req).await.status()
        }
    };
    assert_eq!(bearer(secret.clone()).await, StatusCode::OK);
    let (_, list) = call(&app, &guest, "GET", "/api/v1/account/tokens", None).await;
    assert_eq!(list.as_array().unwrap().len(), 1);
    // 一覧にトークンそのものは出ない
    assert!(!list.to_string().contains(&secret));

    // 管理者は人のトークンを見て消せる
    let (_, theirs) = call(&app, &admin, "GET", "/api/v1/users/guest/tokens", None).await;
    assert_eq!(theirs[0]["name"], "mcp");
    // 自分のものでないトークンは、自分の入口からは消せない
    let id = theirs[0]["id"].as_i64().unwrap();
    let (status, _) = call(
        &app,
        &admin,
        "DELETE",
        &format!("/api/v1/account/tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // 止めると、閲覧者のセッションもトークンも通らない
    let (status, user) = call(
        &app,
        &admin,
        "PATCH",
        "/api/v1/users/guest",
        Some(json!({ "disabled": true })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(user["disabled"], true);
    assert_eq!(bearer(secret.clone()).await, StatusCode::UNAUTHORIZED);
    let (status, _) = call(&app, &guest, "GET", "/api/v1/account", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    call(
        &app,
        &admin,
        "PATCH",
        "/api/v1/users/guest",
        Some(json!({ "disabled": false })),
    )
    .await;
    assert_eq!(bearer(secret.clone()).await, StatusCode::OK);
    let (status, _) = call(
        &app,
        &admin,
        "DELETE",
        &format!("/api/v1/users/guest/tokens/{id}"),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(bearer(secret).await, StatusCode::UNAUTHORIZED);

    // 最後の管理者は閲覧者にできず、自分は消せない
    let (status, _) = call(
        &app,
        &admin,
        "PATCH",
        "/api/v1/users/miru",
        Some(json!({ "role": "viewer" })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, _) = call(&app, &admin, "DELETE", "/api/v1/users/miru", None).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // パスワードを変えると、ほかの端末のセッションは終わる
    let other = log_in(&app, "miru", "correct horse").await;
    let (status, _) = call(
        &app,
        &admin,
        "PUT",
        "/api/v1/account/password",
        Some(json!({ "current": "wrong", "new": "battery staple" })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = call(
        &app,
        &admin,
        "PUT",
        "/api/v1/account/password",
        Some(json!({ "current": "correct horse", "new": "battery staple" })),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&app, &admin, "GET", "/api/v1/account", None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = call(&app, &other, "GET", "/api/v1/account", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // すべての端末からログアウト
    let (status, _) = call(&app, &admin, "DELETE", "/api/v1/account/sessions", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, _) = call(&app, &admin, "GET", "/api/v1/account", None).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 管理者がユーザーを消す
    let admin = log_in(&app, "miru", "battery staple").await;
    let (status, _) = call(&app, &admin, "DELETE", "/api/v1/users/guest", None).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, users) = call(&app, &admin, "GET", "/api/v1/users", None).await;
    assert_eq!(users.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn account_needs_a_user_even_without_auth() {
    let (_dir, app) = app().await;
    let (status, body) = call(&app, "", "GET", "/api/v1/account", None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(body.to_string().contains("hell-mon user add"));
}

#[tokio::test]
async fn logs_that_stopped_arriving_are_told() {
    let (_dir, mut state) = common::state().await;
    // 見張りを切っていれば何も言わない
    assert!(get(&router(state.clone()), "/api/v1/arrival")
        .await
        .is_null());
    // 試験のログの日付は決まっているので、実行した時刻との差が上限の内か外かで確かめる
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let age = u32::try_from((now - common::FROM).unsigned_abs() / 60).unwrap();
    let mut told = async |max_silent_minutes| {
        state.arrival = Some(hell_mon::arrival::ArrivalWatch {
            max_silent_minutes,
            ignore_hosts: vec![],
        });
        get(&router(state.clone()), "/api/v1/arrival").await
    };
    let silent = told(1).await;
    assert_eq!(silent["state"], "silent");
    assert_eq!(
        silent["silent"],
        json!([{ "host": "helium", "last_seen": "2026-12-02T01:00:02Z" }])
    );
    assert!(silent["message"].as_str().unwrap().contains("helium"));
    let ok = told(age + 60).await;
    assert_eq!(ok["state"], "ok");
    assert!(ok["message"].is_null());
}

#[tokio::test]
async fn audit_that_stopped_is_told() {
    let (dir, mut state) = common::state().await;
    // 設定に [audit] が無ければ見ない
    assert!(get(&router(state.clone()), "/api/v1/audit").await.is_null());
    let last_run = dir.path().join("last-run.json");
    state.audit = Some(hell_mon::audit::AuditWatch {
        last_run: last_run.clone(),
        max_age_hours: 36,
    });
    let app = router(state);
    assert_eq!(get(&app, "/api/v1/audit").await["state"], "missing");
    std::fs::write(&last_run, r#"{"finished_at":"2001-01-01T00:00:00Z"}"#).unwrap();
    let old = get(&app, "/api/v1/audit").await;
    assert_eq!(old["state"], "stale");
    assert_eq!(old["finished_at"], "2001-01-01T00:00:00Z");
    assert!(old["message"].as_str().unwrap().contains("止まっている"));
    let now = time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap();
    std::fs::write(&last_run, json!({ "finished_at": now }).to_string()).unwrap();
    let ok = get(&app, "/api/v1/audit").await;
    assert_eq!(ok["state"], "ok");
    assert!(ok["message"].is_null());
}

#[tokio::test]
async fn openapi_describes_every_route() {
    let (_dir, app) = app().await;
    let doc = get(&app, "/api/v1/openapi.json").await;
    let paths = doc["paths"].as_object().unwrap();
    for path in [
        "/api/v1/summary",
        "/api/v1/aggregate",
        "/api/v1/blocks",
        "/api/v1/geo/map",
        "/api/v1/geo/lookup",
        "/api/v1/events",
        "/api/v1/events/{id}",
        "/api/v1/entities/ip/{ip}",
        "/api/v1/sources",
        "/api/v1/arrival",
        "/api/v1/audit",
        "/api/v1/audit/findings",
        "/api/v1/audit/report",
        "/api/v1/stream",
        "/api/v1/session",
        "/api/v1/account",
        "/api/v1/account/tokens",
        "/api/v1/blocks/control",
        "/api/v1/blocks/control/block",
        "/api/v1/blocks/control/unblock",
        "/api/v1/blocks/control/release",
        "/api/v1/users",
        "/api/v1/users/{name}",
    ] {
        assert!(paths.contains_key(path), "{path} が文書に無い");
    }
    assert_eq!(paths.len(), 32);
    // OpenAPI 3.1 では、応答の説明 (description) は省けない
    for (path, item) in paths {
        for (method, op) in item.as_object().unwrap() {
            for (status, res) in op["responses"].as_object().unwrap() {
                let text = res["description"].as_str().unwrap_or_default();
                assert!(!text.is_empty(), "{method} {path} の {status} に説明が無い");
            }
        }
    }
    assert_eq!(
        doc["components"]["securitySchemes"]["bearer"]["scheme"],
        "bearer"
    );
    let names: Vec<&str> = doc["paths"]["/api/v1/events"]["get"]["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["name"].as_str().unwrap())
        .collect();
    for name in ["range", "from", "to", "filter", "kind", "cursor", "limit"] {
        assert!(names.contains(&name), "{name}");
    }
    assert!(doc["info"]["description"]
        .as_str()
        .unwrap()
        .contains("action:!drop"));
    assert!(doc["components"]["schemas"]["EventRow"]["properties"]["raw"].is_object());

    // 認証なしのときも、状態は「通っている」と答える
    let session = get(&app, "/api/v1/session").await;
    assert_eq!(session["auth_required"], false);
    assert_eq!(session["authenticated"], true);
    let sources = get(&app, "/api/v1/sources").await;
    assert_eq!(sources["columns"][0]["name"], "source");

    let req = request("GET", "/api/docs/").body(Body::empty()).unwrap();
    let res = send(&app, req).await;
    assert_eq!(res.status(), StatusCode::OK);
}

#[tokio::test]
async fn geo_map_groups_sources_by_place() {
    let (_dir, app) = app().await;
    let body = get(&app, &format!("/api/v1/geo/map?{RANGE}")).await;
    assert_eq!(body["available"], true);
    // 送信元のある 7 件のうち、場所が分かるのは 6 件 (192.0.2.11 は表に無い)
    assert_eq!(body["total"], 7);
    assert_eq!(body["located"], 6);
    let places = body["places"].as_array().unwrap();
    assert_eq!(places.len(), 3);
    assert_eq!(places[0]["city"], "Amsterdam");
    assert_eq!(places[0]["country_code"], "NL");
    assert_eq!(places[0]["count"], 4);
    assert_eq!(places[0]["src_ips"], 2);
    assert_eq!(places[0]["top_ips"][0]["ip"], "203.0.113.5");
    assert_eq!(places[0]["groups"][0]["kind"], "firewall");
    assert_eq!(body["countries"].as_array().unwrap().len(), 3);
    // 設定に場所が無いので、宛先アドレスから引く
    assert_eq!(body["home"]["label"], "Tokyo");
    assert_eq!(body["home"]["source"], "dst_ip");
    // ホストごとの場所と、点ごとの宛先のホスト
    assert_eq!(body["homes"][0]["host"], "helium");
    assert_eq!(body["homes"][0]["count"], 6);
    assert_eq!(body["homes"][0]["home"]["label"], "Tokyo");
    assert_eq!(
        places[0]["hosts"],
        serde_json::json!([{ "host": "helium", "count": 4 }])
    );

    // 絞り込みと上限が効く
    let body = get(&app, &format!("/api/v1/geo/map?{RANGE}&kind=sshd&limit=1")).await;
    assert_eq!(body["total"], 2);
    assert_eq!(body["places"].as_array().unwrap().len(), 1);
    assert_eq!(body["places"][0]["count"], 2);
}

#[tokio::test]
async fn geo_lookup_returns_null_for_unknown_addresses() {
    let (_dir, app) = app().await;
    let body = get(&app, "/api/v1/geo/lookup?ips=203.0.113.5,10.0.0.1").await;
    assert_eq!(body["places"]["203.0.113.5"]["country_code"], "NL");
    assert_eq!(
        body["networks"],
        serde_json::json!({
            "203.0.113.5": { "asn": 64500, "org": "Example Hosting" },
            "10.0.0.1": null,
        })
    );
    assert!(body["places"]["10.0.0.1"].is_null());
    let (status, _) = get_from(&app, "127.0.0.1:8317", "/api/v1/geo/lookup?ips=nope").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = get_from(&app, "127.0.0.1:8317", "/api/v1/geo/lookup").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn country_and_city_work_as_filter_and_group() {
    let (_dir, app) = app().await;
    let rows = |body: &Value| -> Vec<(Value, i64)> {
        body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r["keys"].clone(), r["value"].as_i64().unwrap()))
            .collect()
    };
    let j = |v: Value| v;
    use serde_json::json;

    // 場所が分からない送信元と、送信元の無いイベントは null にまとまる
    let body = get(&app, &format!("/api/v1/aggregate?{RANGE}&group_by=country")).await;
    assert_eq!(body["table"], "rollup_1m");
    assert_eq!(
        rows(&body),
        [
            (j(json!(["NL"])), 4),
            (j(json!([null])), 2),
            (j(json!(["BR"])), 1),
            (j(json!(["US"])), 1),
        ]
    );
    let body = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=country&metric=unique_src_ips"),
    )
    .await;
    assert_eq!(rows(&body)[0], (json!(["NL"]), 2));
    assert_eq!(rows(&body).iter().map(|r| r.1).sum::<i64>(), 5);

    // ほかの切り口と混ぜられる。順は group_by のとおり
    let body = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=kind,country,city&filter=NOT%20kind:nginx_access&limit=2"),
    )
    .await;
    assert_eq!(
        rows(&body),
        [
            (json!(["firewall", "NL", "Amsterdam"]), 2),
            (json!(["sshd", "NL", "Amsterdam"]), 2),
        ]
    );
    // 時系列
    let body = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=country&bucket=3600&country=NL"),
    )
    .await;
    let points: Vec<(i64, i64)> = body["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["t"].as_i64().unwrap(), r["value"].as_i64().unwrap()))
        .collect();
    assert_eq!(points, [(1_796_148_000, 2), (1_796_169_600, 2)]);

    // 絞り込み。事前集計の表でも events でも同じ行が残る
    for (filter, count) in [
        ("country:NL", 4),
        ("country:nl", 4),
        ("country:!NL", 4),
        ("NOT country:NL", 4),
        ("country:NL OR country:BR", 5),
        ("country:NL kind:sshd", 2),
        ("country:JP", 0),
        ("city:Amsterdam", 4),
        ("city:Ash*", 1),
        ("country:NL city:!Amsterdam", 0),
    ] {
        let q = filter.replace(' ', "%20");
        let summary = get(&app, &format!("/api/v1/summary?{RANGE}&filter={q}")).await;
        assert_eq!(summary["total"], count, "{filter}");
        let events = get(&app, &format!("/api/v1/events?{RANGE}&filter={q}")).await;
        assert_eq!(
            events["events"].as_array().unwrap().len() as i64,
            count,
            "{filter}"
        );
    }
    let map = get(&app, &format!("/api/v1/geo/map?{RANGE}&country=BR")).await;
    assert_eq!(map["countries"].as_array().unwrap().len(), 1);
    assert_eq!(map["total"], 1);

    for bad in [
        "filter=country:Japan",
        "country=JPN",
        "filter=country:%3EJP",
    ] {
        let (status, _) = get_from(
            &app,
            "127.0.0.1:8317",
            &format!("/api/v1/summary?{RANGE}&{bad}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad}");
    }
}

#[tokio::test]
async fn asn_and_org_work_as_filter_and_group() {
    let (_dir, state) = common::state().await;
    let app = router(state);
    let keys = |body: &serde_json::Value| -> serde_json::Value {
        body["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| serde_json::json!([r["keys"], r["value"]]))
            .collect()
    };
    // 組織でまとめると、番号が違っても同じ名前は 1 つになる。名前の分からないものは null
    let body = get(&app, &format!("/api/v1/aggregate?{RANGE}&group_by=org")).await;
    assert_eq!(
        keys(&body),
        serde_json::json!([
            [["Example Hosting"], 4],
            [[null], 3],
            [["Example Cloud"], 1]
        ])
    );
    // 番号は数。国とも組み合わせられる
    let body = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=asn,org,country&filter=asn:AS64500"),
    )
    .await;
    assert_eq!(
        keys(&body),
        serde_json::json!([[[64500, "Example Hosting", "NL"], 3]])
    );
    let body = get(
        &app,
        &format!("/api/v1/aggregate?{RANGE}&group_by=org&metric=unique_src_ips&limit=1"),
    )
    .await;
    assert_eq!(keys(&body), serde_json::json!([[["Example Hosting"], 2]]));

    for (query, count) in [
        ("filter=asn:64500", 3),
        ("asn=AS64501", 1),
        ("org=Example%20Hosting", 4),
        ("filter=org:example*", 5),
        ("filter=org:!%22Example%20Hosting%22", 4),
        ("filter=org:%22Example%20Hosting%22%20kind:sshd", 2),
        ("filter=asn:64502%20country:BR", 1),
        ("filter=asn:1", 0),
    ] {
        let summary = get(&app, &format!("/api/v1/summary?{RANGE}&{query}")).await;
        assert_eq!(summary["total"], count, "{query}");
        let events = get(&app, &format!("/api/v1/events?{RANGE}&{query}")).await;
        assert_eq!(
            events["events"].as_array().unwrap().len() as i64,
            count,
            "{query}"
        );
    }
    let map = get(&app, &format!("/api/v1/geo/map?{RANGE}&asn=64502")).await;
    assert_eq!(map["total"], 1);

    let (status, _) = get_from(
        &app,
        "127.0.0.1:8317",
        &format!("/api/v1/summary?{RANGE}&asn=example"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// 国のデータベースと組織のデータベースは別。片方だけのときは、無い方だけを断る
#[tokio::test]
async fn each_question_needs_its_own_database() {
    let only_places = hell_mon::geo::Geo::table([], None);
    let only_networks = hell_mon::geo::Geo::disabled().with_networks([]);
    for (geo, ok, ng, hint) in [
        (only_places, "country", "org", "asn_database"),
        (only_networks, "org", "country", "GeoIP"),
    ] {
        let (_dir, state) = common::state_with_geo(geo).await;
        let app = router(state);
        for query in ["group_by=", "filter=a:"] {
            let path = |field: &str| {
                let query = match query {
                    "group_by=" => format!("group_by={field}"),
                    _ => format!("filter={field}:JP"),
                };
                format!("/api/v1/aggregate?{RANGE}&{query}")
            };
            let (status, body) = get_from(&app, "127.0.0.1:8317", &path(ok)).await;
            assert_eq!(status, StatusCode::OK, "{ok}: {body}");
            let (status, body) = get_from(&app, "127.0.0.1:8317", &path(ng)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{ng}: {body}");
            assert!(body.to_string().contains(hint), "{body}");
        }
    }
    let (_dir, state) = common::state_with_geo(hell_mon::geo::Geo::disabled()).await;
    assert!(get(&router(state), "/api/v1/sources").await["asn"].is_null());
}

#[tokio::test]
async fn country_needs_a_geoip_database() {
    let (_dir, state) = common::state_with_geo(hell_mon::geo::Geo::disabled()).await;
    let app = router(state);
    for query in ["group_by=country", "filter=city:Tokyo"] {
        let (status, body) = get_from(
            &app,
            "127.0.0.1:8317",
            &format!("/api/v1/aggregate?{RANGE}&{query}"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert!(body.to_string().contains("GeoIP"), "{body}");
    }
    let map = get(&app, &format!("/api/v1/geo/map?{RANGE}&country=NL")).await;
    assert_eq!(map["available"], false);
    assert!(get(&app, "/api/v1/sources").await["geoip"].is_null());
}
