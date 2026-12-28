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
    assert_eq!((scan.asn, scan.org.as_deref()), (Some(64502), None));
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
    // 外で配られている既知のスキャナーの一覧ではない
    assert_eq!(listed.reason.text, "過去に止めた相手一覧にある");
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

/// hell-audit の webscan は、繰り返す相手の遮断を延ばし、その長さを書く
#[tokio::test]
async fn the_length_in_the_log_wins_over_the_configured_one() {
    let (dir, state) = state().await;
    let ban = |at: &str, rest: &str| {
        format!("{at}+09:00 daemon.info hell-defense-webscan-ban[10] [webscan {rest}")
    };
    let lines = [
        // 10 日前からの 30 日の遮断。この日の期間より前に始まり、まだ効いている
        ban("2026-11-22T01:00:00", "ban] SRC=192.0.2.61 CLASS=trap HITS=1 SECONDS=2592000 TIMES=3"),
        // 7 日の遮断を、途中で人が外した
        ban("2026-11-28T01:00:00", "ban] SRC=192.0.2.62 CLASS=trap HITS=1 SECONDS=604800 TIMES=3"),
        "2026-11-29T01:00:00+09:00 authpriv.notice sudo:     miru : TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/sbin/nft delete element inet hell_webscan ban4 { 192.0.2.62 }".to_owned(),
        // この日より前に始まった、1 日の遮断。前と同じで、始まった日にだけ出す
        ban("2026-12-01T20:00:00", "ban] SRC=192.0.2.63 CLASS=trap HITS=1 SECONDS=86400 TIMES=1"),
        ban("2026-12-02T01:00:00", "ban] SRC=192.0.2.64 CLASS=probe HITS=3 SECONDS=259200 TIMES=2"),
        // 起動し直したときの記録だけがある、7 日の遮断
        ban("2026-12-02T02:00:00", "restore] SRC=192.0.2.65 REMAINING=432000 SECONDS=604800"),
        ban("2026-12-02T03:00:00", "net] SRC=192.0.3.0/24 SOURCES=2 SECONDS=86400"),
    ];
    ingest(&dir, "long", &[("webscan-ban", lines.to_vec())]).await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let mut long = targets(&page);
    long.retain(|target| target.starts_with("192.0.2.6"));
    assert_eq!(long, ["192.0.2.64", "192.0.2.65", "192.0.2.61"]);
    let end = |target: &str| find(&page, target).expires_at.clone().unwrap();
    assert_eq!(end("192.0.2.61"), "2026-12-21T16:00:00Z");
    assert_eq!(end("192.0.2.64"), "2026-12-04T16:00:00Z");
    assert_eq!(end("192.0.2.65"), "2026-12-06T17:00:00Z");
    assert_eq!(
        find(&page, "192.0.2.64").reason.text,
        "無いものを探す要求が 3 回 (続けて 2 回目の遮断)"
    );
    assert_eq!(find(&page, "192.0.2.64").reason.times, Some(2));
    assert_eq!(find(&page, "192.0.2.61").status, BlockStatus::Active);
}

/// 残りの時間がありえない `restore` の行は、遮断の一覧を壊さず、もとの遮断の期限も変えない
#[tokio::test]
async fn a_restore_with_an_impossible_remaining_time_is_ignored() {
    let (dir, state) = state().await;
    let line = |at: &str, rest: &str| {
        format!("2026-12-02T{at}+09:00 daemon.info hell-defense-webscan-ban[10] [webscan {rest}")
    };
    let lines = [
        line(
            "01:00:00",
            "ban] SRC=192.0.2.81 CLASS=trap HITS=1 SECONDS=86400 TIMES=1",
        ),
        // ミリ秒にすると i64 に入らない
        line(
            "02:00:00",
            "restore] SRC=192.0.2.81 REMAINING=9000000000000000000 SECONDS=86400",
        ),
        // i64 にも入らない
        line(
            "02:00:00",
            "restore] SRC=192.0.2.81 REMAINING=18446744073709551615 SECONDS=86400",
        ),
        // 入るが、遮断の長さの上限 (30 日) を超える
        line(
            "02:00:00",
            "restore] SRC=192.0.2.82 REMAINING=999999999999 SECONDS=86400",
        ),
        // 上限ちょうどは使う
        line(
            "02:00:00",
            "restore] SRC=192.0.2.83 REMAINING=2592000 SECONDS=2592000",
        ),
    ];
    ingest(&dir, "odd", &[("webscan-ban", lines.to_vec())]).await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let mut odd = targets(&page);
    odd.retain(|target| target.starts_with("192.0.2.8"));
    assert_eq!(odd, ["192.0.2.83", "192.0.2.81"]);
    let end = |target: &str| find(&page, target).expires_at.clone().unwrap();
    assert_eq!(end("192.0.2.81"), "2026-12-02T16:00:00Z");
    assert_eq!(end("192.0.2.83"), "2026-12-31T17:00:00Z");
}

/// hell-audit の webscan の、長い時間で数えた遮断と、404 での遮断。記録だけの行は遮断にしない
#[tokio::test]
async fn slow_and_404_bans_say_what_was_counted() {
    let (dir, state) = state().await;
    let mark = |at: &str, src: &str, mark: &str, path: &str| {
        format!("2026-12-02T{at}+09:00 local7.info webscan {src} {mark} 404 443 \"GET {path}\"")
    };
    let ban = |at: &str, rest: &str| {
        format!("2026-12-02T{at}+09:00 daemon.info hell-defense-webscan-ban[10] [webscan {rest}")
    };
    ingest(
        &dir,
        "slow",
        &[
            (
                "webscan",
                vec![
                    mark("01:00:00", "192.0.2.71", "probe", "/.env"),
                    mark("05:00:00", "192.0.2.71", "probe", "/.git/config"),
                    mark("09:00:00", "192.0.2.71", "probe", "/a.sql"),
                    mark("09:00:00", "192.0.2.72", "notfound", "/wp-login-old"),
                ],
            ),
            (
                "webscan-ban",
                vec![
                    ban("09:00:01", "ban] SRC=192.0.2.71 CLASS=probe HITS=3 RULE=probe_slow WINDOW=86400 SECONDS=86400 TIMES=1"),
                    ban("09:00:01", "ban] SRC=192.0.2.72 CLASS=notfound HITS=20 RULE=notfound WINDOW=600 SECONDS=86400 TIMES=1"),
                    ban("09:00:01", "ban] SRC=192.0.2.73 CLASS=bad HITS=30 RULE=bad_slow WINDOW=86400 SECONDS=86400 TIMES=1"),
                    ban("09:00:01", "watch] SRC=192.0.2.74 RULE=notfound COUNT=20 WINDOW=600 ALSO=no"),
                ],
            ),
        ],
    )
    .await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let slow = &find(&page, "192.0.2.71").reason;
    assert_eq!((slow.code.as_str(), slow.hits), ("probe", Some(3)));
    assert_eq!(slow.text, "無いものを探す要求が 24 時間に違うパスで 3 個");
    assert_eq!(slow.paths, ["/a.sql", "/.git/config", "/.env"]);
    let missing = &find(&page, "192.0.2.72").reason;
    assert_eq!(missing.code, "notfound");
    assert_eq!(
        missing.text,
        "存在しないパス (404) への要求が 10 分に違うパスで 20 個"
    );
    assert_eq!(missing.paths, ["/wp-login-old"]);
    assert_eq!(
        find(&page, "192.0.2.73").reason.text,
        "壊れた要求が 24 時間に 30 回"
    );
    assert!(!targets(&page).contains(&"192.0.2.74"));
}

/// portscan の 1 回目は nftables の規則が、2 回目からの長さは hell-defense-portscan-ban が決める
#[tokio::test]
async fn a_longer_portscan_ban_is_read_from_the_service_that_extends_it() {
    let (dir, state) = state().await;
    let kernel = |at: &str, what: &str, src: &str| {
        format!("{at}+09:00 kern.info kernel: [nft portscan {what}] IN=ens3 OUT= SRC={src} DST=198.51.100.20 LEN=44 PROTO=TCP SPT=40001 DPT=23 SYN URGP=0")
    };
    let ban = |at: &str, rest: &str| {
        format!("{at}+09:00 daemon.info hell-defense-portscan-ban[10] [portscan {rest}")
    };
    let kernel_lines = [
        kernel("2026-12-02T01:00:00", "ban", "192.0.2.71"),
        kernel("2026-12-02T02:00:00", "ban", "192.0.2.72"),
        kernel("2026-12-02T03:00:00", "net", "2001:db8:7:1::5"),
    ];
    let ban_lines = [
        ban(
            "2026-11-22T01:00:00",
            "ban] SRC=192.0.2.70 SECONDS=2592000 TIMES=3",
        ),
        ban(
            "2026-12-02T00:00:00",
            "start] allow=1 ban=86400,604800,2592000",
        ),
        ban(
            "2026-12-02T01:00:00.2",
            "ban] SRC=192.0.2.71 SECONDS=604800 TIMES=2",
        ),
        ban(
            "2026-12-02T02:00:00.2",
            "ban] SRC=192.0.2.72 SECONDS=86400 TIMES=1",
        ),
        ban(
            "2026-12-02T03:00:00.2",
            "ban] SRC=2001:db8:7:1::/64 SECONDS=604800 TIMES=2",
        ),
        ban(
            "2026-12-02T04:00:00",
            "restore] SRC=192.0.2.73 REMAINING=432000 SECONDS=604800",
        ),
    ];
    ingest(
        &dir,
        "long",
        &[
            ("kernel", kernel_lines.to_vec()),
            ("hell-defense-portscan-ban", ban_lines.to_vec()),
        ],
    )
    .await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let mut long = targets(&page);
    long.retain(|t| t.starts_with("192.0.2.7") || t.starts_with("2001:db8:7:"));
    // カーネルの行とサービスの行は、1 つの遮断
    assert_eq!(
        long,
        [
            "2001:db8:7:1::/64",
            "192.0.2.72",
            "192.0.2.71",
            "192.0.2.73",
            "192.0.2.70"
        ]
    );
    let end = |target: &str| find(&page, target).expires_at.clone().unwrap();
    assert_eq!(end("192.0.2.70"), "2026-12-21T16:00:00Z");
    assert_eq!(end("192.0.2.71"), "2026-12-08T16:00:00Z");
    assert_eq!(end("192.0.2.72"), "2026-12-02T17:00:00Z");
    assert_eq!(end("2001:db8:7:1::/64"), "2026-12-08T18:00:00Z");
    assert_eq!(end("192.0.2.73"), "2026-12-06T19:00:00Z");
    let again = &find(&page, "192.0.2.71").reason;
    assert_eq!((again.code.as_str(), again.times), ("portscan", Some(2)));
    assert_eq!(again.ports, [23]);
    assert_eq!(
        again.text,
        "短い時間に、閉じたポートをいくつも試した (続けて 2 回目の遮断)"
    );
    let page = search(
        &state.queries,
        BlockArgs {
            mechanism: Some("webscan".into()),
            ..BlockArgs::default()
        },
    )
    .await;
    assert!(!targets(&page).contains(&"192.0.2.71"));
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

/// `(プログラム名, 時刻から後ろの行)` を 1 つのパイプラインとして取り込む
async fn ingest(dir: &tempfile::TempDir, name: &str, logs: &[(&str, Vec<String>)]) {
    let root = dir.path().join(name);
    for (program, lines) in logs {
        for (day, rest) in lines.iter().map(|l| l.split_at(10)) {
            let path = root.join(format!("{}/{program}.log", day.replace('-', "/")));
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            let before = fs::read_to_string(&path).unwrap_or_default();
            fs::write(&path, format!("{before}{day}{rest}\n")).unwrap();
        }
    }
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    let pipeline = Pipeline {
        name: name.into(),
        host: Some("helium".into()),
        root,
        format: None,
        per_host: false,
    };
    hell_mon::ingest::run_once(&pipeline, &hell_mon::builtin_parsers(), &store)
        .await
        .unwrap();
}

/// nginx のアクセスログ 1 行。`at` は `2026-12-01T09:00:00` (日本時間)
/// 角かっこの時刻がイベントの時刻になるので、合わせる
fn access(at: &str, ip: &str, status: u16) -> String {
    let (date, time) = at.split_once('T').unwrap();
    let (month, day) = match date.split_at(8) {
        ("2026-11-", day) => ("Nov", day),
        (_, day) => ("Dec", day),
    };
    format!(
        "{at}+09:00 local5.info nginx-access: {ip} - - [{day}/{month}/2026:{time} +0900] \
         \"POST /mcp HTTP/1.1\" {status} 10 \"-\" \"client/1.0\""
    )
}

fn ban(at: &str, target: &str, class: &str) -> String {
    format!(
        "{at}+09:00 daemon.info webscan-ban[10] [webscan ban] SRC={target} CLASS={class} HITS=1"
    )
}

/// 同じ日に、1 分おきの要求を `count` 件
fn requests(day: &str, ip: &str, status: u16, count: usize) -> Vec<String> {
    (0..count)
        .map(|i| access(&format!("{day}T09:{i:02}:00"), ip, status))
        .collect()
}

/// 遮断の前の使われ方が違う送信元を並べた状態。遮断はどれも 12/2 の午前
async fn used_before() -> (tempfile::TempDir, AppState) {
    let (dir, state) = common::state().await;
    let old = "2026-12-01";
    let access_log = [
        // ずっと使えていた
        requests(old, "192.0.2.10", 200, 12),
        // 同じ /24 の別のアドレスが使えていた
        requests(old, "192.0.3.20", 200, 12),
        // 成功より失敗が多い
        requests(old, "192.0.4.10", 200, 12),
        requests(old, "192.0.4.10", 404, 13),
        // 成功が少ない
        requests(old, "192.0.5.10", 200, 9),
        // 遮断の直前に来たばかり
        requests("2026-12-02", "192.0.6.10", 200, 12),
        // 8 日前まで
        requests("2026-11-24", "192.0.7.10", 200, 12),
        // 遮断のあとに使えるようになった
        requests("2026-12-03", "192.0.8.10", 200, 12),
        // IPv6 は /64 ごと。省いた書き方のアドレスも同じ範囲に入る
        requests(old, "2001:db8:0:5::9", 200, 12),
        requests(old, "2001:db8:0:50::9", 404, 30),
    ]
    .concat();
    let morning = "2026-12-02T09:30:00";
    let waf = |ip: &str, id: &str, msg: &str, uri: &str| {
        format!(
            "2026-12-02T09:29:59+09:00 local5.err nginx-error: 2026/12/02 09:29:59 [error] 1#1: *5 \
             [client {ip}] ModSecurity: Access denied with code 403 (phase 2). Matched \"x\" \
             [file \"/etc/a.conf\"] [line \"1\"] [id \"{id}\"] [rev \"\"] [msg \"{msg}\"] [data \"\"] \
             [severity \"2\"] [ver \"\"] [maturity \"0\"] [accuracy \"0\"] [hostname \"192.0.2.1\"] \
             [uri \"{uri}\"] [unique_id \"1.2\"] [ref \"\"], client: {ip}, server: example.com, \
             request: \"POST {uri} HTTP/1.1\", host: \"example.com\""
        )
    };
    ingest(
        &dir,
        "used",
        &[
            ("nginx-access", access_log),
            (
                "sshd-session",
                vec![format!(
                    "{old}T08:00:00+09:00 auth.info sshd-session[1]: Accepted publickey for miru \
                     from 192.0.9.10 port 50000 ssh2: ED25519 SHA256:x"
                )],
            ),
            (
                "nginx-error",
                vec![
                    waf(
                        "192.0.2.10",
                        "942100",
                        "SQL Injection Attack Detected",
                        "/mcp",
                    ),
                    waf(
                        "192.0.2.10",
                        "949110",
                        "Inbound Anomaly Score Exceeded",
                        "/mcp",
                    ),
                    waf(
                        "192.0.3.10",
                        "942100",
                        "SQL Injection Attack Detected",
                        "/mcp",
                    ),
                    waf("192.0.4.10", "930120", "OS File Access Attempt", "/x"),
                ],
            ),
            (
                "webscan-ban",
                [
                    "192.0.2.10",
                    "192.0.3.10",
                    "192.0.4.10",
                    "192.0.5.10",
                    "192.0.6.10",
                    "192.0.7.10",
                    "192.0.8.10",
                    "192.0.9.10",
                    "2001:db8:0:5::/64",
                    "2001:db8:0:50::/64",
                ]
                .iter()
                .map(|ip| ban(morning, ip, "attack"))
                // 同じ /24 が使えていても、自分は探りに来ただけの相手
                .chain([ban("2026-12-02T09:31:00", "192.0.3.30", "probe")])
                .collect(),
            ),
        ],
    )
    .await;
    (dir, state)
}

#[tokio::test]
async fn a_block_of_a_client_that_worked_before_is_marked() {
    let (_dir, state) = used_before().await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let codes = |target: &str| -> Vec<&str> {
        let marks = &find(&page, target).prior_use;
        marks.iter().map(|m| m.code.as_str()).collect()
    };
    assert_eq!(codes("192.0.2.10"), ["web"]);
    assert_eq!(codes("192.0.3.10"), ["web_net"]);
    assert_eq!(codes("192.0.9.10"), ["login"]);
    assert_eq!(codes("2001:db8:0:5::/64"), ["web"]);
    for other in [
        "192.0.4.10",
        "192.0.5.10",
        "192.0.6.10",
        "192.0.7.10",
        "192.0.8.10",
        "2001:db8:0:50::/64",
        "192.0.3.30",
    ] {
        assert!(codes(other).is_empty(), "{other}: {:?}", codes(other));
    }

    let mark = &find(&page, "192.0.2.10").prior_use[0];
    assert_eq!(mark.count, 12);
    assert_eq!(mark.first_seen, "2026-12-01T00:00:00Z");
    assert_eq!(mark.last_seen, "2026-12-01T00:11:00Z");
    assert!(page.causes.is_none());
}

#[tokio::test]
async fn marked_blocks_can_be_listed_with_what_caused_them() {
    let (_dir, state) = used_before().await;
    let args = BlockArgs {
        prior_use: true,
        ..BlockArgs::default()
    };
    let page = search(&state.queries, args.clone()).await;
    let mut found = targets(&page);
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "192.0.2.10",
            "192.0.3.10",
            "192.0.9.10",
            "2001:db8:0:5::/64"
        ]
    );
    assert_eq!(page.total, 4);
    let counts: Vec<i64> = page.counts.iter().map(|c| c.count).collect();
    assert_eq!(counts, [4, 0, 0, 0]);

    // 点数の合計で止めるだけのルール (949110) は、もとのルールがあれば数えない
    let causes = page.causes.as_ref().unwrap();
    let rules: Vec<_> = causes
        .iter()
        .filter_map(|c| Some((c.rule_id.as_deref()?, c.path.as_deref()?, c.blocks)))
        .collect();
    assert_eq!(rules, [("942100", "/mcp", 2)]);
    assert_eq!(causes[0].targets, ["192.0.2.10", "192.0.3.10"]);

    // 1 件ずつ読んでも、原因は全部から数える
    let one = BlockArgs {
        limit: Some(1),
        ..args
    };
    let one = search(&state.queries, one).await;
    assert_eq!((one.blocks.len(), one.total), (1, 4));
    assert_eq!(one.causes, page.causes);
}

#[tokio::test]
async fn the_api_and_mcp_can_list_marked_blocks() {
    let (_dir, state) = used_before().await;
    let app = router(state);
    let (status, api) = get(&app, &format!("/api/v1/blocks?{RANGE}&prior_use=true")).await;
    assert_eq!(status, StatusCode::OK, "{api}");
    assert_eq!(api["total"], 4);
    assert_eq!(api["causes"][0]["rule_id"], "942100");
    let (status, all) = get(&app, &format!("/api/v1/blocks?{RANGE}&prior_use=false")).await;
    assert_eq!((status, &all["causes"]), (StatusCode::OK, &Value::Null));
    assert!(all["total"].as_i64().unwrap() > 4);
    let (status, _) = get(&app, &format!("/api/v1/blocks?{RANGE}&prior_use=yes")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    let (is_error, text) = call(&app, json!({ "from": FROM, "to": TO, "prior_use": true })).await;
    assert!(!is_error, "{text}");
    let mcp: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(mcp["blocks"], api["blocks"]);
    assert_eq!(mcp["causes"], api["causes"]);
}

/// 要求がとても多い相手は、新しいものだけを数え、そう書く
#[tokio::test]
async fn a_very_busy_client_is_counted_up_to_a_limit() {
    let (dir, state) = common::state().await;
    let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
        .await
        .unwrap();
    // 遮断の前の 12000 秒に、1 秒に 1 件
    sqlx::query(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 12000) \
         INSERT INTO events (ts, source, kind, action, severity, host, src_ip, attrs, raw) \
         SELECT (? - i) * 1000, 'x', 'nginx_access', 'request', 'info', 'helium', '192.0.3.1', \
         '{\"status\":200}', '' FROM n",
    )
    .bind(FROM + 9 * 3600)
    .execute(store.pool())
    .await
    .unwrap();
    let line = ban("2026-12-02T09:00:00", "192.0.3.1", "attack");
    ingest(&dir, "busy", &[("webscan-ban", vec![line])]).await;
    let page = search(&state.queries, BlockArgs::default()).await;
    let mark = &find(&page, "192.0.3.1").prior_use[0];
    assert_eq!(mark.count, 10_000);
    assert!(mark.text.contains("10000 件以上"), "{}", mark.text);
}
