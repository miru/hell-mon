//! 報告の受け口の通し試験: 登録したサーバーの報告だけを受け取り、監査ツールが読む形で書き出せること。

use std::path::Path;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hell_mon::receive::{router, Kind, ReceiveStore};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use tower::ServiceExt;

async fn store(dir: &Path) -> ReceiveStore {
    ReceiveStore::open(&dir.join("receive/receive.db"))
        .await
        .unwrap()
}

/// 架空の報告。`note` を変えると別の報告になる
fn report(note: &str) -> Value {
    json!({
        "schema": 1, "agent_version": "0.1.0", "hostname": "liar",
        "os": {"id": "ubuntu", "version_id": "26.04", "pretty_name": "Ubuntu", "family": "debian"},
        "generated_at": "2026-12-02T00:00:00Z",
        "modules": {"host": {"version": 1, "duration_ms": 1, "status": "failed", "reason": note}},
    })
}

async fn send(app: &axum::Router, token: &str, body: impl Into<Body>) -> (StatusCode, String) {
    send_as(app, token, &[("content-type", "application/json")], body).await
}

async fn send_as(
    app: &axum::Router,
    token: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> (StatusCode, String) {
    send_to(app, "/ingest/v1/inventory", token, headers, body).await
}

async fn send_to(
    app: &axum::Router,
    path: &str,
    token: &str,
    headers: &[(&str, &str)],
    body: impl Into<Body>,
) -> (StatusCode, String) {
    let mut request = Request::post(path).header("authorization", format!("Bearer {token}"));
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(body.into()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[tokio::test]
async fn stores_once_masks_and_exports() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let token = store.add("web1").await.unwrap();
    store.add("silent1").await.unwrap();

    let body = report("curl --password hunter2 と -F key=identity").to_string();
    let (status, text) = send(&app, &token, body.clone()).await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::CREATED, r#"{"result":"stored"}"#)
    );
    let (status, text) = send(&app, &token, body).await;
    assert_eq!(
        (status, text.as_str()),
        (StatusCode::OK, r#"{"result":"duplicate"}"#)
    );

    let out = dir.path().join("out");
    store.export(&out, Kind::Inventory).await.unwrap();
    assert_eq!(files(&out), ["silent1", "web1"]);
    assert!(files(&out.join("silent1")).is_empty());
    let names = files(&out.join("web1"));
    assert_eq!(names.len(), 1, "{names:?}");
    let saved = std::fs::read_to_string(out.join("web1").join(&names[0])).unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(&saved).unwrap(),
        report("curl --password *** と -F key=identity")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("receive")), 0o700);
        assert_eq!(mode(&dir.path().join("receive/receive.db")), 0o600);
        assert_eq!(mode(&out.join("web1")), 0o700);
        assert_eq!(mode(&out.join("web1").join(&names[0])), 0o600);
    }
}

#[tokio::test]
async fn needs_the_token_of_a_registered_host() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let body = report("x").to_string();
    let unknown = format!("hellmon_ingest_{}", "0".repeat(64));
    for token in ["", "hellmon_0", &unknown] {
        // 1 台も登録していなくても断る
        assert_eq!(
            send(&app, token, body.clone()).await.0,
            StatusCode::UNAUTHORIZED
        );
    }
    let old = store.add("web1").await.unwrap();
    let new = store.rotate("WEB1").await.unwrap();
    assert_eq!(
        send(&app, &old, body.clone()).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(send(&app, &new, body.clone()).await.0, StatusCode::CREATED);
    store.remove("web1").await.unwrap();
    assert_eq!(send(&app, &new, body).await.0, StatusCode::UNAUTHORIZED);
    assert!(store.hosts().await.unwrap().is_empty());

    store.add("web1").await.unwrap();
    for name in ["web1", "Web1", "", ".", "..", "../web1", "a/b", "名前"] {
        assert!(store.add(name).await.is_err(), "{name}");
    }
    assert_eq!(store.hosts().await.unwrap()[0].reports, 0, "報告も消える");
}

#[tokio::test]
async fn refuses_what_it_cannot_keep_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let with = |key: &str, value: Value| {
        let mut r = report("x");
        r[key] = value;
        r.to_string()
    };
    let cases = [
        ("a", "{".to_owned(), StatusCode::BAD_REQUEST),
        ("b", with("modules", json!([])), StatusCode::BAD_REQUEST),
        (
            "c",
            with("generated_at", json!("昨日")),
            StatusCode::BAD_REQUEST,
        ),
        (
            "d",
            with("schema", json!(2)),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "e",
            with("generated_at", json!("2999-01-01T00:00:00Z")),
            StatusCode::UNPROCESSABLE_ENTITY,
        ),
        (
            "f",
            with("x", json!("x".repeat(2 * 1024 * 1024))),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            "g",
            with("x", json!(vec![0; 100_001])),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ];
    for (host, body, expected) in cases {
        let token = store.add(host).await.unwrap();
        assert_eq!(send(&app, &token, body).await.0, expected, "{host}");
    }
    let token = store.add("h").await.unwrap();
    for headers in [
        &[][..],
        &[("content-type", "text/plain")],
        &[
            ("content-type", "application/json"),
            ("content-encoding", "gzip"),
        ],
    ] {
        let (status, _) = send_as(&app, &token, headers, report("x").to_string()).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let hosts = store.hosts().await.unwrap();
    assert!(
        hosts
            .iter()
            .all(|h| h.reports == 0 && h.inventory.rejected().is_some()),
        "{hosts:?}"
    );

    let (_, reason) = hosts[4].inventory.rejected().unwrap();
    assert!(reason.contains("報告の時刻が先になっている"), "{reason}");

    // 次の報告を受け取れば、断ったことは知らせない。文字列の中のコンマは、値の数に入れない
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let commas = with("x", json!("\\\",".repeat(200_000)));
    assert_eq!(send(&app, &token, commas).await.0, StatusCode::CREATED);
    let hosts = store.hosts().await.unwrap();
    assert!(hosts
        .iter()
        .find(|h| h.name == "h")
        .unwrap()
        .inventory
        .rejected()
        .is_none());
}

#[tokio::test]
async fn one_host_cannot_fill_the_disk_or_push_out_the_past() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let token = store.add("web1").await.unwrap();
    let other = store.add("db1").await.unwrap();
    let big = |n: i32| report(&format!("{n}{}", " ".repeat(1_900_000))).to_string();
    for n in 0..4 {
        assert_eq!(send(&app, &token, big(n)).await.0, StatusCode::CREATED);
    }
    assert_eq!(
        send(&app, &token, big(4)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert_eq!(send(&app, &other, big(0)).await.0, StatusCode::CREATED);
    let hosts = store.hosts().await.unwrap();
    assert_eq!(hosts[1].reports, 4);

    // 書き直すと伸びる数は、伸びたあとの長さで数える
    let token = store.add("wide1").await.unwrap();
    let wide = |n: i32| {
        let numbers = vec!["1e15"; 90_000].join(",");
        let text = report(&n.to_string()).to_string();
        format!(r#"{{"x":[{numbers}],{}"#, &text[1..])
    };
    assert!(wide(0).len() < 500_000);
    for n in 0..4 {
        assert_eq!(send(&app, &token, wide(n)).await.0, StatusCode::CREATED);
    }
    assert_eq!(
        send(&app, &token, wide(4)).await.0,
        StatusCode::TOO_MANY_REQUESTS
    );
    assert!(hosts[1].inventory.rejected().is_some());
}

/// パッケージだけの報告。`version` を変えると別の報告になる
fn packages(version: &str) -> Value {
    let mut report = report("x");
    report["partial"] = json!(true);
    report["modules"] = json!({"packages": {"version": 2, "duration_ms": 1, "status": "ok",
        "facts": {"data": {"packages": [{"source": "curl", "version": version}]}}}});
    report
}

#[tokio::test]
async fn packages_are_kept_apart_from_the_daily_reports() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let token = store.add("web1").await.unwrap();
    store.add("silent1").await.unwrap();
    let json = [("content-type", "application/json")];
    let send_packages = async |token: &str, body: &Value| {
        send_to(&app, "/ingest/v1/packages", token, &json, body.to_string())
            .await
            .0
    };
    let daily = report("daily");
    assert_eq!(
        send(&app, &token, daily.to_string()).await.0,
        StatusCode::CREATED
    );
    assert_eq!(
        send_packages("wrong", &packages("1")).await,
        StatusCode::UNAUTHORIZED
    );
    for version in ["1", "2 --password hunter2"] {
        assert_eq!(
            send_packages(&token, &packages(version)).await,
            StatusCode::CREATED
        );
    }
    assert_eq!(
        send_packages(&token, &packages("2 --password hunter2")).await,
        StatusCode::OK
    );

    // 取り違えたものは、どちらも断る
    assert_eq!(
        send(&app, &token, packages("3").to_string()).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );
    let mut empty = packages("3");
    empty["modules"] = json!({"host": {}});
    for body in [&daily, &empty] {
        assert_eq!(
            send_packages(&token, body).await,
            StatusCode::UNPROCESSABLE_ENTITY
        );
    }

    let read = |dir: &Path| -> Value {
        let names = files(dir);
        assert_eq!(names.len(), 1, "{names:?}");
        serde_json::from_slice(&std::fs::read(dir.join(&names[0])).unwrap()).unwrap()
    };
    // 毎日の書き出しは変わらない
    let out = dir.path().join("daily");
    store.export(&out, Kind::Inventory).await.unwrap();
    assert_eq!(read(&out.join("web1")), daily);
    // こちらは最新の 1 件だけ
    let out = dir.path().join("packages");
    store.export(&out, Kind::Packages).await.unwrap();
    assert_eq!(files(&out), ["silent1", "web1"]);
    assert!(files(&out.join("silent1")).is_empty());
    assert_eq!(read(&out.join("web1")), packages("2 --password ***"));

    let hosts = store.hosts().await.unwrap();
    assert_eq!((hosts[1].name.as_str(), hosts[1].reports), ("web1", 1));
    assert!(hosts[1].packages.received_at.is_some());
    assert!(hosts[1].packages.rejected().is_some());
    assert_eq!(hosts[0].packages.received_at, None);
}

/// 一方の断った理由は、もう一方の書き出しを失敗にしない
#[tokio::test]
async fn a_refused_package_report_does_not_mark_the_daily_one() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let app = router(store.clone());
    let token = store.add("web1").await.unwrap();
    let json = [("content-type", "application/json")];
    let (status, _) = send_to(&app, "/ingest/v1/packages", &token, &json, "{").await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let host = store.hosts().await.unwrap().remove(0);
    assert!(host.inventory.rejected().is_none());
    assert!(host.packages.rejected().is_some());
}

/// パッケージだけの報告の量の上限に達しても、毎日の報告は届く
#[tokio::test]
async fn packages_have_their_own_daily_limit() {
    let dir = tempfile::tempdir().unwrap();
    let store = store(dir.path()).await;
    let token = store.add("web1").await.unwrap();
    let json = [("content-type", "application/json")];
    let mut refused = 0;
    for n in 0..15 {
        // 1 分の回数の上限に当たらないように、数え直す
        let app = router(store.clone());
        let body = packages(&format!("{n}{}", " ".repeat(1_900_000))).to_string();
        match send_to(&app, "/ingest/v1/packages", &token, &json, body)
            .await
            .0
        {
            StatusCode::CREATED => assert_eq!(refused, 0),
            status => {
                assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 2);
    let app = router(store.clone());
    let (status, _) = send(&app, &token, report("daily").to_string()).await;
    assert_eq!(status, StatusCode::CREATED);
}
