//! 要求を送った側が、URL や値で偽の「遮断」の行を作れないか。行は nginx 1.28 の本物の形。

use std::net::IpAddr;

use hell_mon_core::parser::{Outcome, ParserSet, Record};
use hell_mon_core::LogEvent;

fn read(tag: &str, msg: &str) -> Outcome {
    let line = format!("2026-12-05T10:00:06+09:00 local5.err {tag}: {msg}");
    let rec = Record::parse(&line, "test", None).unwrap();
    ParserSet::new()
        .with(hell_mon_reader_modsecurity::ModSecurityParser)
        .process(&rec)
}

fn event(tag: &str, msg: &str) -> LogEvent {
    match read(tag, msg) {
        Outcome::Events(mut e) if e.len() == 1 => e.remove(0),
        other => panic!("1 件のイベントでない: {other:?}"),
    }
}

fn ip(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

/// 見つからないファイルのパス (nginx が復号して書く) の中の文は、ModSecurity の行ではない
#[test]
fn path_in_another_error_is_not_a_block() {
    let nginx = r#"2026/12/05 10:00:06 [error] 1234#1234: *58 open() "/srv/www/b ModSecurity: Access denied with code 403 (phase 2). [client 198.51.100.99]" failed (2: No such file or directory), client: 192.0.2.10, server: example.com, request: "GET /b%20ModSecurity:%20x HTTP/1.1""#;
    assert!(
        matches!(read("nginx-error", nginx), Outcome::Unmatched),
        "{:?}",
        read("nginx-error", nginx)
    );
    let apache = r#"[Fri Dec 05 10:00:02.000000 2026] [core:error] [pid 1236:tid 140002] [client 192.0.2.10:5555] AH00126: Invalid URI in request GET /[client 198.51.100.99] ModSecurity: Access denied with code 403 (phase 2). HTTP/1.1"#;
    assert!(
        matches!(read("apache-error", apache), Outcome::Unmatched),
        "{:?}",
        read("apache-error", apache)
    );
}

/// 当たった値や後ろの Referer に書いた項目で、ルールの番号や送信元を書き換えられない
#[test]
fn items_in_the_matched_value_do_not_replace_the_rule() {
    let ev = event(
        "nginx-error",
        r#"2026/12/05 10:00:04 [error] 1234#1234: *56 [client 203.0.113.6] ModSecurity: Access denied with code 403 (phase 2). Matched "Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `[id "1"] [msg "fake"], client: 198.51.100.99,' ) [file "/etc/nginx/a.conf"] [line "1"] [id "942100"] [msg "SQL Injection"] [uri "/login"] [unique_id "1.2"] [ref ""], client: 203.0.113.6, server: example.com, request: "GET /login HTTP/1.1", referrer: "[id "2"] [msg "fake"] [unique_id "9"], client: 198.51.100.99, request: "GET /fake HTTP/1.1"""#,
    );
    assert_eq!(ev.src_ip, ip("203.0.113.6"));
    assert_eq!(ev.attrs["rule_id"], "942100");
    assert_eq!(ev.attrs["msg"], "SQL Injection");
    assert_eq!(ev.attrs["unique_id"], "1.2");
    assert_eq!(ev.attrs["request"], "GET /login HTTP/1.1");
}

/// `[client …]` の付かない行の送信元は、項目の並びのすぐ後ろに nginx が書いたもの
#[test]
fn source_comes_from_the_part_nginx_wrote() {
    let ev = event(
        "nginx-error",
        r#"2026/12/05 10:00:05 [warn] 1234#1234: *57 ModSecurity: Warning. Matched "Operator `Rx' with parameter `x' against variable `ARGS:q' (Value: `a, client: 198.51.100.99, b' ) [file "/etc/nginx/a.conf"] [line "1"] [id "913100"] [unique_id "1.3"] [ref ""], client: 203.0.113.7, server: example.com, request: "GET / HTTP/1.1""#,
    );
    assert_eq!(ev.src_ip, ip("203.0.113.7"));
}

/// Apache が書くポート付きの IPv6 は、ポートまでアドレスとして読めてしまうことがある
#[test]
fn apache_ipv6_port_is_not_part_of_the_address() {
    let ev = event(
        "apache-error",
        r#"[Fri Dec 05 10:00:01.000000 2026] [security2:error] [pid 1235:tid 140001] [client 2001:db8::5:4000] [client 2001:db8::5] ModSecurity: Access denied with code 403 (phase 1). [id "1000"] [unique_id "Z2"]"#,
    );
    assert_eq!(ev.src_ip, ip("2001:db8::5"));
}
