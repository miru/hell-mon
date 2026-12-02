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

async fn count(store: &SqliteStore, sql: &str) -> i64 {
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
        "2026/12/02/audispd.log",
        "2026-12-02T10:00:00+09:00 local6.info audispd: type=SYSCALL\n",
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
    };
    let store = SqliteStore::open(&dir.path().join("a.db")).await.unwrap();
    assert!(run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .is_err());
}
