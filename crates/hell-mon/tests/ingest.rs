//! 取り込みの通し試験: 日ごとのフォルダを読み、SQLite に保存し、続きから再開できること。

use std::fs;
use std::io::Write;
use std::path::Path;

use hell_mon::config::Pipeline;
use hell_mon::ingest::{run_once, Stats};
use hell_mon::store::SqliteStore;

const UFW: &str = "kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51234 DPT=3389 SYN URGP=0";

fn append(root: &Path, rel: &str, text: &str) {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

async fn count(store: &SqliteStore, sql: &'static str) -> i64 {
    sqlx::query_scalar(sql)
        .fetch_one(store.pool())
        .await
        .unwrap()
}

#[tokio::test]
async fn ingests_resumes_and_rolls_up() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("logs");
    let pipeline = Pipeline {
        name: "helium".into(),
        host: Some("helium".into()),
        root: root.clone(),
        format: None,
        per_host: false,
    };
    let parsers = hell_mon::builtin_parsers();
    let store = SqliteStore::open(&dir.path().join("db/hell-mon.db"))
        .await
        .unwrap();

    append(
        &root,
        "2026/12/02/kernel.log",
        &format!(
            "2026-12-02T03:14:15+09:00 {UFW}\n\
             2026-12-02T03:14:45+09:00 {UFW}\n\
             2026-12-02T03:15:10+09:00 {UFW}\n\
             2026-12-02T03:16:00+09:00 kern.info kernel: audit: something else\n\
             2026-12-02T03:17:00+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 SRC=broken\n\
             this is not a log line\n\
             2026-12-02T03:18:00+09:00 {UFW}"
        ), // 最後の行は改行がまだ無い (書きかけ)
    );
    append(
        &root,
        "2026/12/02/sshd-session.log",
        "2026-12-02T09:00:00+09:00 auth.info sshd-session[1]: Accepted publickey for miru from 100.64.1.2 port 50000 ssh2: ED25519 SHA256:x\n",
    );
    append(
        &root,
        "2026/12/02/nginx-access.log",
        "2026-12-02T10:00:00+09:00 local5.info nginx-access: 192.0.2.10 - - [02/Dec/2026:10:00:00 +0900] \"GET / HTTP/1.1\" 200 10 \"-\" \"-\"\n",
    );
    // パーサーの無いファイルは読まない
    append(
        &root,
        "2026/12/02/cron.log",
        "2026-12-02T10:00:00+09:00 cron.info CRON[1]: (root) CMD (true)\n",
    );

    let stats = run_once(&pipeline, &parsers, &store).await.unwrap();
    assert_eq!(
        stats,
        Stats {
            lines: 8,
            events: 5,
            skipped: 1,
            failures: 2
        }
    );
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 5);
    assert_eq!(count(&store, "SELECT count(*) FROM parse_errors").await, 2);
    assert_eq!(
        count(
            &store,
            "SELECT count(*) FROM parse_errors WHERE parser = 'envelope'"
        )
        .await,
        1
    );

    // 同じ分の 2 件は 1 行にまとまる。1 時間と 1 日の集計は 3 件
    assert_eq!(
        count(
            &store,
            "SELECT count FROM rollup_1m WHERE kind = 'firewall' AND bucket = 1796148840"
        )
        .await,
        2
    );
    assert_eq!(
        count(&store, "SELECT count FROM rollup_1h WHERE kind = 'firewall' AND src_ip = '203.0.113.5' AND dst_port = 3389 AND proto = 'tcp' AND action = 'drop'").await,
        3
    );
    assert_eq!(count(&store, "SELECT sum(count) FROM rollup_1d").await, 5);

    // 保存した中身
    let (ts, source, host, src_ip, dst_port, attrs): (i64, String, String, String, i64, String) =
        sqlx::query_as(
            "SELECT ts, source, host, src_ip, dst_port, attrs FROM events WHERE kind = 'firewall' ORDER BY ts LIMIT 1",
        )
        .fetch_one(store.pool())
        .await
        .unwrap();
    assert_eq!(ts, 1796148855000); // 2026-12-01T18:14:15Z
    assert_eq!((source.as_str(), host.as_str()), ("helium", "helium"));
    assert_eq!((src_ip.as_str(), dst_port), ("203.0.113.5", 3389));
    let attrs: serde_json::Value = serde_json::from_str(&attrs).unwrap();
    assert_eq!(attrs["rule"], "ufw");

    // 何も増えていなければ何もしない
    assert_eq!(
        run_once(&pipeline, &parsers, &store).await.unwrap(),
        Stats::default()
    );

    // 書きかけの行が完成し、翌日のファイルもできた
    append(&root, "2026/12/02/kernel.log", "\n");
    append(
        &root,
        "2026/12/03/kernel.log",
        &format!("2026-12-03T00:00:01+09:00 {UFW}\n"),
    );
    let stats = run_once(&pipeline, &parsers, &store).await.unwrap();
    assert_eq!((stats.lines, stats.events), (2, 2));
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 7);
    assert_eq!(count(&store, "SELECT sum(count) FROM rollup_1m").await, 7);

    // 開き直しても続きから
    drop(store);
    let store = SqliteStore::open(&dir.path().join("db/hell-mon.db"))
        .await
        .unwrap();
    assert_eq!(
        run_once(&pipeline, &parsers, &store).await.unwrap(),
        Stats::default()
    );
    assert_eq!(count(&store, "SELECT count(*) FROM events").await, 7);
}

#[tokio::test]
async fn missing_root_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let pipeline = Pipeline {
        name: "helium".into(),
        host: None,
        root: dir.path().join("nope"),
        format: None,
        per_host: false,
    };
    let store = SqliteStore::open(&dir.path().join("a.db")).await.unwrap();
    assert!(run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .is_err());
}

/// 秘密らしい文字列は隠してから保存し、元のログファイルは 1 バイトも変えない。
#[tokio::test]
async fn masks_secrets_and_leaves_log_files_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("logs");
    let pipeline = Pipeline {
        name: "helium".into(),
        host: Some("helium".into()),
        root: root.clone(),
        format: None,
        per_host: false,
    };
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();

    // 秘密の検査に引っかからないよう、試験用のトークンは実行時に組み立てる
    let pro_token = format!("C1{}", "4kZq9Xw2Lm7Rt".repeat(2));
    let api_token = format!("tok{}", "9fQ2x".repeat(3));
    let password = "hunter2-very-secret";
    append(
        &root,
        "2026/12/02/sudo.log",
        &format!(
            "2026-12-02T09:01:00+09:00 auth.info sudo: miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/pro attach {pro_token}\n\
             2026-12-02T09:02:00+09:00 auth.info sudo: miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/mysql -u root --password {password} app\n\
             2026-12-02T09:03:00+09:00 auth.info sudo: unexpected line with password={password}\n"
        ),
    );
    append(
        &root,
        "2026/12/02/nginx-access.log",
        &format!(
            "2026-12-02T10:00:00+09:00 local5.info nginx-access: 192.0.2.10 - - [02/Dec/2026:10:00:00 +0900] \"GET /api/items?access_token={api_token}&page=2 HTTP/1.1\" 200 10 \"https://miru:{password}@example.com/\" \"-\"\n\
             not a log line, api_key={api_token}\n"
        ),
    );
    let files = ["2026/12/02/sudo.log", "2026/12/02/nginx-access.log"].map(|rel| root.join(rel));
    let before: Vec<_> = files
        .iter()
        .map(|p| {
            (
                fs::read(p).unwrap(),
                fs::metadata(p).unwrap().modified().unwrap(),
            )
        })
        .collect();
    // 読み取り専用でも取り込める (書き込み用には開かない)
    for p in &files {
        let mut perms = fs::metadata(p).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(p, perms).unwrap();
    }

    let stats = run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .unwrap();
    assert_eq!(
        stats,
        Stats {
            lines: 5,
            events: 3,
            skipped: 0,
            failures: 2
        }
    );

    // データベースのどこにも秘密が残っていない
    let events: Vec<(String, String)> = sqlx::query_as("SELECT attrs, raw FROM events ORDER BY id")
        .fetch_all(store.pool())
        .await
        .unwrap();
    let errors: Vec<(String, String)> =
        sqlx::query_as("SELECT reason, raw FROM parse_errors ORDER BY id")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!((events.len(), errors.len()), (3, 2));
    for (a, b) in events.iter().chain(&errors) {
        for secret in [pro_token.as_str(), api_token.as_str(), password] {
            assert!(
                !a.contains(secret) && !b.contains(secret),
                "秘密が残っている: {a} {b}"
            );
        }
    }

    // 隠した跡は残り、ほかの項目はそのまま読める
    let command = |attrs: &str| {
        serde_json::from_str::<serde_json::Value>(attrs).unwrap()["command"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let (sudo, nginx): (Vec<_>, Vec<_>) =
        events.iter().partition(|(_, raw)| raw.contains(" sudo: "));
    assert_eq!(command(&sudo[0].0), "/usr/bin/pro attach ***");
    assert_eq!(
        command(&sudo[1].0),
        "/usr/bin/mysql -u root --password *** app"
    );
    assert!(sudo[0].1.ends_with("COMMAND=/usr/bin/pro attach ***"));
    assert!(nginx[0].1.contains("access_token=***&page=2"));
    assert!(nginx[0].1.contains("https://miru:***@example.com/"));
    assert!(errors.iter().any(|(_, raw)| raw.ends_with("password=***")));
    assert!(errors.iter().any(|(_, raw)| raw.ends_with("api_key=***")));

    // 元のファイルは中身も更新時刻も変わっていない
    for (p, (bytes, modified)) in files.iter().zip(&before) {
        assert_eq!(&fs::read(p).unwrap(), bytes);
        assert_eq!(&fs::metadata(p).unwrap().modified().unwrap(), modified);
    }
}

/// 形式を決めたパイプラインは、ファイル名に関わらず定義ファイルの形式で読む。
/// 秘密のマスクは、定義ファイルの形式にも同じように効く。
#[tokio::test]
async fn format_pipeline_reads_every_file_with_the_definition() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("fortigate");
    let config = hell_mon::config::Config::parse(&format!(
        "database = \"{db}\"\n[[pipeline]]\nname = \"fg\"\nhost = \"fgt-edge\"\nroot = \"{root}\"\nformat = \"fortigate\"\n",
        db = dir.path().join("a.db").display(),
        root = root.display(),
    ))
    .unwrap();
    let parsers = hell_mon::parsers(&config).unwrap();
    let pipeline = &config.pipelines[0];
    let store = SqliteStore::open(&config.database).await.unwrap();

    let password = "hunter2-very-secret";
    append(
        &root,
        "2026/12/04/anything.log",
        &format!(
            "2026-12-04T05:00:01+09:00 local7.warning date=2026-12-04 time=05:00:01 type=\"traffic\" subtype=\"forward\" eventtime=1796328001 srcip=203.0.113.5 srcport=51234 dstip=198.51.100.20 dstport=3389 proto=6 action=\"deny\" policyid=0\n\
             2026-12-04T05:00:02+09:00 local7.info date=2026-12-04 time=05:00:02 type=\"event\" subtype=\"system\" level=\"warning\" action=\"login\" msg=\"login failed password={password}\"\n\
             2026-12-04T05:00:03+09:00 local7.info nothing to read\n"
        ),
    );
    let stats = run_once(pipeline, &parsers, &store).await.unwrap();
    assert_eq!(
        stats,
        Stats {
            lines: 3,
            events: 2,
            skipped: 0,
            failures: 1
        }
    );
    let row: (String, String, String, i64) =
        sqlx::query_as("SELECT kind, action, src_ip, dst_port FROM events WHERE action = 'drop'")
            .fetch_one(store.pool())
            .await
            .unwrap();
    assert_eq!(
        row,
        (
            "fortigate".into(),
            "drop".into(),
            "203.0.113.5".into(),
            3389
        )
    );
    let dump: Vec<(String, String)> = sqlx::query_as("SELECT raw, attrs FROM events")
        .fetch_all(store.pool())
        .await
        .unwrap();
    assert!(dump
        .iter()
        .all(|(raw, attrs)| !raw.contains(password) && !attrs.contains(password)));

    // 無い形式を書いた設定は、読み始める前に断る
    let bad = hell_mon::config::Config::parse(&format!(
        "database = \"a.db\"\n[[pipeline]]\nname = \"x\"\nroot = \"{}\"\nformat = \"nope\"\n",
        root.display()
    ))
    .unwrap();
    assert!(hell_mon::parsers(&bad).is_err());
}

/// `[formats] dir` の定義は、同じ id の組み込みの定義より先に使う。
#[test]
fn user_definitions_override_builtin_ones() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(
        dir.path().join("fortigate.toml"),
        "id = \"fortigate\"\nversion = \"mine\"\n[extract]\nmethod = \"kv\"\n[[variant]]\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("myapp.toml"),
        "id = \"myapp\"\nprograms = [\"myapp\"]\n[extract]\nmethod = \"json\"\n[[variant]]\n",
    )
    .unwrap();
    let config = hell_mon::config::Config::parse(&format!(
        "database = \"a.db\"\n[formats]\ndir = \"{}\"\n[[pipeline]]\nname = \"x\"\nroot = \"/tmp\"\n",
        dir.path().display()
    ))
    .unwrap();
    let parsers = hell_mon::parsers(&config).unwrap();
    let versions: Vec<_> = parsers
        .iter()
        .filter(|p| p.id() == "fortigate")
        .map(|p| p.version())
        .collect();
    assert_eq!(versions, ["mine"]);
    assert!(parsers.handles_program("myapp"));
}

/// ホストごとに分けた置き場 (`<root>/<ホスト名>/YYYY/MM/DD`) を 1 つのパイプラインで読み、
/// ホスト名はフォルダの名前から取る。事前集計もホストごとに分かれる。
#[tokio::test]
async fn per_host_pipeline_takes_host_from_folder() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("sources");
    append(
        &root,
        "helium/2026/12/02/kernel.log",
        "2026-12-02T03:14:15+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51234 DPT=3389 SYN URGP=0\n",
    );
    append(
        &root,
        "web1/2026/12/02/sshd.log",
        "2026-12-02T09:06:00+09:00 authpriv.info sshd[1310]: Failed password for root from 203.0.113.5 port 4242 ssh2\n\
         2026-12-02T09:06:01+09:00 authpriv.info sshd[1310]: Failed password for root from 203.0.113.5 port 4242 ssh2\n",
    );
    let pipeline = Pipeline {
        name: "sources".into(),
        host: None,
        root,
        format: None,
        per_host: true,
    };
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let parsers = hell_mon::builtin_parsers();
    let stats = run_once(&pipeline, &parsers, &store).await.unwrap();
    assert_eq!(stats.events, 3);
    let rows: Vec<(String, i64)> =
        sqlx::query_as("SELECT host, count(*) FROM events GROUP BY host ORDER BY host")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(rows, [("helium".into(), 1), ("web1".into(), 2)]);
    let rollup: Vec<(String, i64)> =
        sqlx::query_as("SELECT host, SUM(count) FROM rollup_1d GROUP BY host ORDER BY host")
            .fetch_all(store.pool())
            .await
            .unwrap();
    assert_eq!(rollup, rows);
    let keys: Vec<String> = sqlx::query_scalar("SELECT file FROM checkpoints ORDER BY file")
        .fetch_all(store.pool())
        .await
        .unwrap();
    assert_eq!(
        keys,
        ["helium/2026/12/02/kernel.log", "web1/2026/12/02/sshd.log"]
    );
    // 2 回目は何も増えない
    assert_eq!(
        run_once(&pipeline, &parsers, &store).await.unwrap(),
        Stats::default()
    );
}

/// 事前集計の 1 行 (bucket, host, kind, action, src_ip, dst_port, proto, count)
type RollupRow = (i64, String, String, String, String, i64, String, i64);

/// ホストの無い前の版の事前集計からは、events から数え直して同じ件数になる
#[tokio::test]
async fn migration_rebuilds_rollups_with_host() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("sources");
    append(
        &root,
        "helium/2026/12/02/kernel.log",
        "2026-12-02T03:14:15+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51234 DPT=3389 SYN URGP=0\n\
         2026-12-02T03:14:16.5+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.5 DST=198.51.100.20 LEN=44 PROTO=TCP SPT=51234 DPT=3389 SYN URGP=0\n\
         2026-12-02T05:00:00+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= SRC=203.0.113.6 DST=198.51.100.20 LEN=44 PROTO=UDP SPT=1 DPT=53 URGP=0\n",
    );
    append(
        &root,
        "web1/2026/12/03/sshd.log",
        "2026-12-03T09:06:00+09:00 authpriv.info sshd[1310]: Failed password for root from 203.0.113.5 port 4242 ssh2\n",
    );
    let path = dir.path().join("hell-mon.db");
    let pipeline = Pipeline {
        name: "sources".into(),
        host: None,
        root,
        format: None,
        per_host: true,
    };
    let dump = |pool: sqlx::SqlitePool| async move {
        let mut all = Vec::new();
        for table in ["rollup_1m", "rollup_1h", "rollup_1d"] {
            let rows: Vec<RollupRow> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
                "SELECT bucket, host, kind, action, src_ip, dst_port, proto, count FROM {table} \
                     ORDER BY 1, 2, 3, 4, 5, 6, 7"
            )))
            .fetch_all(&pool)
            .await
            .unwrap();
            all.push(rows);
        }
        all
    };
    let before = {
        let store = SqliteStore::open(&path).await.unwrap();
        run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
            .await
            .unwrap();
        let before = dump(store.pool().clone()).await;
        // 前の版 (ホストの無い事前集計) に戻す
        let old = "(bucket INTEGER NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, \
                   src_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, proto TEXT NOT NULL, \
                   count INTEGER NOT NULL, \
                   PRIMARY KEY (bucket, kind, action, src_ip, dst_port, proto)) WITHOUT ROWID";
        for table in ["rollup_1m", "rollup_1h", "rollup_1d"] {
            sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
                "DROP TABLE {table}; CREATE TABLE {table} {old};"
            )))
            .execute(store.pool())
            .await
            .unwrap();
        }
        sqlx::raw_sql(
            "DROP TABLE block_orders; DROP INDEX events_host_ts; PRAGMA user_version = 3;",
        )
        .execute(store.pool())
        .await
        .unwrap();
        store.pool().close().await;
        before
    };
    // 03:14:15 と 03:14:16.5 は同じ 1 分にまとまる
    assert_eq!(before[0].len(), 3);
    assert_eq!(before[0][0].7, 2);
    let store = SqliteStore::open(&path).await.unwrap();
    assert_eq!(dump(store.pool().clone()).await, before);
}
