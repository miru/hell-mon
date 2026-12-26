//! 画面からの手動の遮断と解除の通し試験。ssh の代わりに `fake-ssh.sh` を動かし、
//! 誰が使えるか、何を送るか、答えをどう残して見せるかを確かめる。

mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use hell_mon::auth::Role;
use hell_mon::config::Config;
use hell_mon::control::Control;
use hell_mon::store::SqliteStore;
use hell_mon::web::{router, AppState};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use time::{Duration as Span, OffsetDateTime};
use tower::ServiceExt;

const PASSWORD: &str = "correct horse battery";
/// 遮断してよい外のアドレス (文書用のアドレスは、特別な範囲として断る)
const BAD: &str = "11.22.33.44";

struct Setup {
    dir: tempfile::TempDir,
    state: AppState,
    pool: sqlx::SqlitePool,
    app: axum::Router,
    admin: String,
    viewer: String,
}

fn control(dir: &Path, pool: sqlx::SqlitePool) -> Control {
    let config = Config::parse(&format!(
        "database = \"x.db\"\n[[pipeline]]\nname = \"a\"\nhost = \"helium\"\nroot = \"/x\"\n\
         [manual_block]\nkey = \"{0}/key\"\nknown_hosts = \"{0}/known hosts\"\n\
         [manual_block.hosts.helium]\naddress = \"server.example\"\nport = 2222\n\
         [manual_block.hosts.web2]\naddress = \"192.0.2.9\"\n",
        dir.display()
    ))
    .unwrap();
    Control::new(pool, config.manual_block.unwrap())
        .with_ssh(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fake-ssh.sh"))
        .with_timeout(Duration::from_secs(5))
}

/// `common::state` が作ったデータベース
async fn open(dir: &Path) -> sqlx::SqlitePool {
    let store = SqliteStore::open(&dir.join("hell-mon.db")).await.unwrap();
    store.pool().clone()
}

async fn setup() -> Setup {
    let (dir, mut state) = common::state().await;
    state
        .auth
        .add_user("boss", Role::Admin, Some(PASSWORD))
        .await
        .unwrap();
    state
        .auth
        .add_user("guest", Role::Viewer, Some(PASSWORD))
        .await
        .unwrap();
    let pool = open(dir.path()).await;
    state.control = Some(Arc::new(control(dir.path(), pool.clone())));
    let app = router(state.clone());
    let mut cookies = Vec::new();
    for name in ["boss", "guest"] {
        let id = state.auth.login(name, PASSWORD).await.unwrap().unwrap();
        cookies.push(format!("{}={id}", hell_mon::auth::SESSION_COOKIE));
    }
    let viewer = cookies.pop().unwrap();
    let admin = cookies.pop().unwrap();
    let setup = Setup {
        dir,
        state,
        pool,
        app,
        admin,
        viewer,
    };
    setup.reply(json!({"ok": true, "result": "blocked", "covered": []}));
    setup
}

impl Setup {
    fn file(&self, name: &str) -> String {
        fs::read_to_string(self.dir.path().join(name)).unwrap_or_default()
    }

    fn reply(&self, reply: Value) {
        fs::write(self.dir.path().join("reply"), format!("{reply}\n")).unwrap();
    }

    /// サーバーに送った要求
    fn requests(&self) -> Vec<Value> {
        let text = self.file("requests");
        text.lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    async fn send(
        &self,
        req: axum::http::request::Builder,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let body = body.map_or(Body::empty(), |b| Body::from(b.to_string()));
        let req = req
            .header("host", "127.0.0.1")
            .header("content-type", "application/json");
        let res = self
            .app
            .clone()
            .oneshot(req.body(body).unwrap())
            .await
            .unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    async fn post(&self, what: &str, body: Value) -> (StatusCode, Value) {
        let req =
            Request::post(format!("/api/v1/blocks/control/{what}")).header("cookie", &self.admin);
        self.send(req, Some(body)).await
    }

    async fn get(&self, cookie: &str, path: &str) -> (StatusCode, Value) {
        self.send(
            Request::get(format!("/api/v1{path}")).header("cookie", cookie),
            None,
        )
        .await
    }

    async fn block(&self, target: &str) -> (StatusCode, Value) {
        self.post(
            "block",
            json!({"host": "helium", "target": target, "hours": 24, "note": "試験"}),
        )
        .await
    }

    async fn listed(&self, query: &str) -> Vec<Value> {
        let (status, page) = self
            .get(
                &self.admin,
                &format!(
                    "/blocks?{query}{}",
                    if query.contains("from=") {
                        ""
                    } else {
                        "&range=7d"
                    }
                ),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        page["blocks"].as_array().unwrap().clone()
    }

    /// 今から `ago` 分前に自動遮断された記録を足す
    async fn banned(&self, ip: &str, prefix: Option<u8>, ago: i64) {
        let ts = (OffsetDateTime::now_utc() - Span::minutes(ago)).unix_timestamp() * 1000;
        let attrs = json!({"class": "probe", "hits": 3, "prefix": prefix});
        sqlx::query(
            "INSERT INTO events (ts, source, kind, action, severity, host, src_ip, attrs, raw) \
             VALUES (?, 'a', 'webscan_ban', 'ban', 'notice', 'helium', ?, ?, '')",
        )
        .bind(ts)
        .bind(ip)
        .bind(attrs.to_string())
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn an_admin_blocks_and_lifts_from_the_screen() {
    let s = setup().await;
    let (status, done) = s.block(BAD).await;
    assert_eq!(
        (status, &done["state"]),
        (StatusCode::OK, &json!("done")),
        "{done}"
    );
    assert_eq!(
        s.requests(),
        [json!({"op": "block", "target": BAD, "seconds": 86400})]
    );

    let blocks = s.listed("mechanism=manual").await;
    assert_eq!(blocks.len(), 1);
    let block = &blocks[0];
    assert_eq!(
        (&block["target"], &block["host"]),
        (&json!(BAD), &json!("helium"))
    );
    assert_eq!(
        (&block["status"], &block["mechanism"]),
        (&json!("active"), &json!("manual"))
    );
    assert_eq!(
        (&block["manual"]["by"], &block["manual"]["note"]),
        (&json!("boss"), &json!("試験"))
    );

    s.reply(json!({"ok": true, "result": "unblocked", "covered": ["scanblock"]}));
    let (status, done) = s
        .post("unblock", json!({"host": "helium", "target": BAD}))
        .await;
    assert_eq!(
        (status, &done["state"]),
        (StatusCode::OK, &json!("done")),
        "{done}"
    );
    assert_eq!(done["covered"], json!(["scanblock"]));
    assert_eq!(s.requests()[1], json!({"op": "unblock", "target": BAD}));
    let blocks = s.listed("mechanism=manual").await;
    assert_eq!(blocks[0]["status"], "lifted");
    assert_eq!(blocks[0]["manual"]["ended_by"], "boss");
}

#[tokio::test]
async fn ssh_is_started_without_a_shell_and_with_fixed_options() {
    let s = setup().await;
    s.block(BAD).await;
    let args = s.file("args");
    let args: Vec<&str> = args.lines().collect();
    let known = format!(
        "UserKnownHostsFile=\"{}/known hosts\"",
        s.dir.path().display()
    );
    for wanted in [
        "StrictHostKeyChecking=yes",
        "BatchMode=yes",
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        &known,
    ] {
        assert!(args.contains(&wanted), "{wanted}: {args:?}");
    }
    assert!(
        args.windows(2).any(|w| w == ["-F", "none"])
            && args.windows(2).any(|w| w == ["-p", "2222"])
    );
    assert!(args.windows(2).any(|w| w == ["-l", "hell-block"]));
    // 相手の名前のあとに、サーバーで動かすコマンドを付けない
    assert_eq!(&args[args.len() - 2..], ["--", "server.example"]);
    // 遮断する相手は引数に出さない
    assert!(!args.iter().any(|a| a.contains(BAD)));
    // hell-mon の環境変数 (API キーなど) を渡さない
    assert!(!s.file("env").contains("CARGO"), "{}", s.file("env"));
}

#[tokio::test]
async fn only_an_admin_signed_in_to_the_screen_can_use_it() {
    let s = setup().await;
    let token = s.state.auth.add_token("boss", "ai").await.unwrap();
    let bearer = format!(
        "Bearer {}",
        serde_json::to_value(&token).unwrap()["token"]
            .as_str()
            .unwrap()
    );
    let body = json!({"host": "helium", "target": BAD, "hours": 24, "note": "x", "seconds": 1});
    for what in ["block", "unblock", "release"] {
        let path = format!("/api/v1/blocks/control/{what}");
        let (none, _) = s.send(Request::post(&path), Some(body.clone())).await;
        let (viewer, _) = s
            .send(
                Request::post(&path).header("cookie", &s.viewer),
                Some(body.clone()),
            )
            .await;
        let (api, _) = s
            .send(
                Request::post(&path).header("authorization", &bearer),
                Some(body.clone()),
            )
            .await;
        // ほかのページが、管理者のブラウザに送らせた要求
        let forged = Request::post(&path)
            .header("cookie", &s.admin)
            .header("sec-fetch-site", "cross-site");
        let (forged, _) = s.send(forged, Some(body.clone())).await;
        assert_eq!(
            (none, viewer, api, forged),
            (
                StatusCode::UNAUTHORIZED,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN,
                StatusCode::FORBIDDEN
            ),
            "{what}"
        );
    }
    let (status, _) = s
        .get(&s.viewer, &format!("/blocks/control?target={BAD}"))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(s.requests(), Vec::<Value>::new());

    // 遮断できるサーバーの名前も、押せる人にだけ知らせる
    let (_, session) = s.get(&s.admin, "/session").await;
    assert_eq!(session["control_hosts"], json!(["helium", "web2"]));
    let (_, session) = s.get(&s.viewer, "/session").await;
    assert_eq!(session["control_hosts"], json!([]));
    let (_, session) = s
        .send(
            Request::get("/api/v1/session").header("authorization", &bearer),
            None,
        )
        .await;
    assert_eq!(session["control_hosts"], json!([]));
}

#[tokio::test]
async fn who_blocked_and_why_is_shown_only_to_admins_on_the_screen() {
    let s = setup().await;
    s.block(BAD).await;
    let token = s.state.auth.add_token("boss", "ai").await.unwrap();
    let bearer = format!(
        "Bearer {}",
        serde_json::to_value(&token).unwrap()["token"]
            .as_str()
            .unwrap()
    );
    let path = "/blocks?range=7d&mechanism=manual";
    let (_, page) = s.get(&s.viewer, path).await;
    assert_eq!(
        (&page["blocks"][0]["target"], &page["blocks"][0]["manual"]),
        (&json!(BAD), &Value::Null)
    );
    let req = Request::get(format!("/api/v1{path}")).header("authorization", bearer);
    let (_, page) = s.send(req, None).await;
    assert_eq!(
        (&page["blocks"][0]["target"], &page["blocks"][0]["manual"]),
        (&json!(BAD), &Value::Null)
    );
}

#[tokio::test]
async fn without_the_setting_or_users_there_is_nothing_to_press() {
    let mut s = setup().await;
    s.state.control = None;
    s.app = router(s.state.clone());
    assert_eq!(s.block(BAD).await.0, StatusCode::NOT_FOUND);
    let (_, session) = s.get(&s.admin, "/session").await;
    assert_eq!(session["control_hosts"], json!([]));

    // ユーザーがいない (認証なしの) ときは、設定があっても使えない
    let (dir, mut state) = common::state().await;
    state.control = Some(Arc::new(control(dir.path(), open(dir.path()).await)));
    s.app = router(state);
    assert_eq!(s.block(BAD).await.0, StatusCode::FORBIDDEN);
    let (_, session) = s.get("", "/session").await;
    assert_eq!(session["control_hosts"], json!([]));
}

#[tokio::test]
async fn refuses_what_must_not_be_sent() {
    let s = setup().await;
    let base = json!({"host": "helium", "target": BAD, "hours": 24, "note": "x"});
    let with = |name: &str, value: Value| {
        let mut body = base.clone();
        body[name] = value;
        body
    };
    let mut bad = vec![
        with("host", json!("other")),
        with("hours", json!(0)),
        with("hours", json!(169)),
        with("note", json!(" \n ")),
        with("note", json!("あ".repeat(201))),
        with("extra", json!(1)),
        json!([]),
    ];
    for target in [
        "10.0.0.1",
        "127.0.0.1",
        "100.64.0.1",
        "203.0.113.5",
        "192.168.1.0/24",
        "::1",
        "fe80::1",
        "::ffff:11.22.33.44",
        "11.0.0.0/8",
        "11.22.33.0/25",
        "11.22.33.44/24",
        "2a00::/32",
        "0.0.0.0/0",
        "-oProxyCommand=id",
        "11.22.33.44; id",
        "example.com",
        "",
    ] {
        bad.push(with("target", json!(target)));
    }
    for body in bad {
        let (status, answer) = s.post("block", body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {answer}");
    }
    assert_eq!(
        s.post(
            "release",
            json!({"host": "helium", "target": BAD, "hours": 25})
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    // 自動遮断の IPv6 は /64 だけ
    let single = json!({"host": "helium", "target": "2a00:1::1", "hours": 24});
    assert_eq!(s.post("release", single).await.0, StatusCode::BAD_REQUEST);
    assert_eq!(s.requests(), Vec::<Value>::new());
    assert!(s.listed("mechanism=manual").await.is_empty());
    // 正しい範囲は通る
    for target in ["11.22.33.0/24", "2a00:1::1", "2a00:1:2:3::/64"] {
        assert_eq!(s.block(target).await.0, StatusCode::OK, "{target}");
    }
}

#[tokio::test]
async fn a_client_that_worked_before_needs_a_second_yes() {
    let s = setup().await;
    let now = OffsetDateTime::now_utc().unix_timestamp() * 1000;
    sqlx::query(
        "INSERT INTO events (ts, source, kind, action, severity, host, src_ip, attrs, raw) \
         VALUES (?, 'a', 'sshd', 'login_ok', 'info', 'helium', ?, '{}', '')",
    )
    .bind(now - 3_600_000)
    .bind(BAD)
    .execute(&s.pool)
    .await
    .unwrap();
    let (status, check) = s
        .get(&s.admin, &format!("/blocks/control?target={BAD}"))
        .await;
    assert_eq!(status, StatusCode::OK, "{check}");
    assert_eq!(check["hosts"][0]["host"], "helium");
    assert_eq!(check["hosts"][0]["prior_use"][0]["code"], "login");
    assert_eq!(check["hosts"][1]["prior_use"], json!([]));

    assert_eq!(s.block(BAD).await.0, StatusCode::CONFLICT);
    assert_eq!(s.requests(), Vec::<Value>::new());
    let mut body =
        json!({"host": "helium", "target": BAD, "hours": 1, "note": "x", "confirmed": true});
    assert_eq!(s.post("block", body.clone()).await.0, StatusCode::OK);
    // 別のサーバーでは使えていない
    body["confirmed"] = json!(false);
    body["host"] = json!("web2");
    assert_eq!(s.post("block", body).await.0, StatusCode::OK);
}

#[tokio::test]
async fn shows_whether_the_server_took_it() {
    let s = setup().await;
    // サーバーが断った
    s.reply(json!({"ok": false, "code": "allow"}));
    let (status, done) = s.block(BAD).await;
    assert_eq!((status, &done["state"]), (StatusCode::OK, &json!("failed")));
    assert!(
        done["message"].as_str().unwrap().contains("遮断しない相手"),
        "{done}"
    );
    let blocks = s.listed("mechanism=manual").await;
    assert_eq!(
        (&blocks[0]["status"], &blocks[0]["expires_at"]),
        (&json!("failed"), &Value::Null)
    );

    // 形の違う答え、知らない符号は、中身を見せない
    for reply in [
        "<script>alert(1)</script>",
        "{\"ok\": false, \"code\": \"<b>x</b>\"}",
        "",
        "{\"ok\": true, \"result\": \"unblocked\"}",
        &"x".repeat(100_000),
    ] {
        fs::write(s.dir.path().join("reply"), reply).unwrap();
        let (_, done) = s.block(BAD).await;
        assert_eq!(done["state"], "unknown", "{reply:.80}");
        assert!(!done.to_string().contains('<'), "{done}");
    }
    // つながらない
    fs::write(s.dir.path().join("reply"), "").unwrap();
    fs::write(s.dir.path().join("exit"), "255").unwrap();
    let (_, done) = s.block(BAD).await;
    assert!(
        done["message"]
            .as_str()
            .unwrap()
            .contains("つながらなかった"),
        "{done}"
    );
    assert_eq!(s.listed("mechanism=manual&status=unknown").await.len(), 6);
    assert_eq!(s.listed("mechanism=manual&status=failed").await.len(), 1);
}

#[tokio::test]
async fn a_silent_server_does_not_hold_the_screen() {
    let mut s = setup().await;
    let slow = control(s.dir.path(), s.pool.clone()).with_timeout(Duration::from_millis(300));
    s.state.control = Some(Arc::new(slow));
    s.app = router(s.state.clone());
    fs::write(s.dir.path().join("sleep"), "").unwrap();
    let started = std::time::Instant::now();
    let (_, done) = s.block(BAD).await;
    assert_eq!(done["state"], "unknown");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn an_order_cut_off_by_a_restart_is_unknown() {
    let s = setup().await;
    sqlx::query(
        "INSERT INTO block_orders (action, host, target, seconds, note, ordered_by, ordered_at, state) \
         VALUES ('block', 'helium', '11.22.33.44/32', 3600, 'x', 'boss', ?, 'sending')",
    )
    .bind(OffsetDateTime::now_utc().unix_timestamp() * 1000)
    .execute(&s.pool)
    .await
    .unwrap();
    s.state.control.as_ref().unwrap().recover().await.unwrap();
    assert_eq!(s.listed("mechanism=manual").await[0]["status"], "unknown");
}

#[tokio::test]
async fn an_automatic_block_is_released_and_stays_out() {
    let s = setup().await;
    s.banned(BAD, None, 60).await;
    s.reply(json!({"ok": true, "result": "released", "covered": ["webscan"]}));
    let (status, done) = s
        .post(
            "release",
            json!({"host": "helium", "target": BAD, "hours": 24, "note": "取引先"}),
        )
        .await;
    assert_eq!(
        (status, &done["state"]),
        (StatusCode::OK, &json!("done")),
        "{done}"
    );
    assert_eq!(
        s.requests(),
        [json!({"op": "release", "target": BAD, "seconds": 86400})]
    );
    let blocks = s.listed("mechanism=auto").await;
    let of = |list: &[Value]| -> Vec<Value> {
        list.iter()
            .filter(|b| b["target"] == BAD)
            .cloned()
            .collect()
    };
    let found = of(&blocks);
    assert_eq!(
        (found.len(), &found[0]["status"]),
        (1, &json!("lifted")),
        "{found:?}"
    );
    assert_eq!(found[0]["manual"]["ended_by"], "boss");
    assert_eq!(found[0]["manual"]["ended_note"], "取引先");

    // 外しているあいだに入れ直されても、サーバーがすぐ外す
    s.banned(BAD, None, -1).await;
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let (from, to) = (now - 86_400, now + 3_600);
    let blocks = of(&s
        .listed(&format!("mechanism=auto&from={from}&to={to}"))
        .await);
    assert!(blocks.iter().all(|b| b["status"] != "active"), "{blocks:?}");
}

#[tokio::test]
async fn blocking_again_replaces_the_end_and_long_blocks_stay_listed() {
    let s = setup().await;
    s.block(BAD).await;
    let mut body = json!({"host": "helium", "target": BAD, "hours": 168, "note": "長く"});
    s.post("block", body.clone()).await;
    let blocks = s.listed("mechanism=manual").await;
    assert_eq!(blocks.len(), 2);
    assert_eq!(
        (&blocks[0]["status"], &blocks[1]["status"]),
        (&json!("active"), &json!("replaced"))
    );

    // 3 日前に始めた 7 日の遮断は、この 24 時間の一覧にも出る
    body["target"] = json!("11.22.33.45");
    s.post("block", body).await;
    sqlx::query("UPDATE block_orders SET ordered_at = ordered_at - 259200000, done_at = done_at - 259200000 WHERE target LIKE '%.45/32'")
        .execute(&s.pool)
        .await
        .unwrap();
    let (_, page) = s
        .get(
            &s.admin,
            "/blocks?range=24h&mechanism=manual&ip=11.22.33.45",
        )
        .await;
    assert_eq!(
        (&page["total"], &page["blocks"][0]["status"]),
        (&json!(1), &json!("active")),
        "{page}"
    );
}

#[tokio::test]
async fn a_lift_on_the_server_itself_is_seen_in_the_sudo_log() {
    let s = setup().await;
    s.block(BAD).await;
    s.block("11.22.33.45").await;
    let sudo = |command: &'static str| {
        let ts = (OffsetDateTime::now_utc() + Span::seconds(1)).unix_timestamp() * 1000;
        sqlx::query(
            "INSERT INTO events (ts, source, kind, action, severity, host, attrs, raw) \
             VALUES (?, 'a', 'sudo', 'sudo', 'info', 'helium', ?, '')",
        )
        .bind(ts)
        .bind(json!({ "command": command }).to_string())
        .execute(&s.pool)
    };
    sudo("/usr/local/sbin/hell-defense-manual unblock 11.22.33.44")
        .await
        .unwrap();
    assert_eq!(s.listed("mechanism=manual&status=active").await.len(), 1);
    sudo("/usr/local/sbin/hell-defense-manual clear")
        .await
        .unwrap();
    assert_eq!(s.listed("mechanism=manual&status=active").await.len(), 0);
}
