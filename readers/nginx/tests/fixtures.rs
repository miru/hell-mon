use hell_mon_core::testing::check_fixtures;
use hell_mon_core::ParserSet;

#[test]
fn fixtures() {
    let parsers = ParserSet::new()
        .with(hell_mon_reader_nginx::NginxAccessParser)
        .with(hell_mon_reader_nginx::ApacheAccessParser);
    check_fixtures(&parsers, concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures"));
}

/// Basic 認証の名前は、確かめる前のものもそのままログに出る。空白や角かっこを入れて、
/// 攻撃の行を「読めない行」にして隠せてはいけない。行は nginx 1.28 が実際に書いた形
#[test]
fn spaces_in_the_user_name_do_not_hide_the_request() {
    use hell_mon_core::parser::{Outcome, Record};
    let parsers = ParserSet::new()
        .with(hell_mon_reader_nginx::NginxAccessParser)
        .with(hell_mon_reader_nginx::ApacheAccessParser);
    for (tag, user) in [
        ("nginx-access", r"a b"),
        ("nginx-access", r"a ["),
        ("nginx-access", r"a\x22 [x] \x22b"),
        (
            "nginx-access",
            r"a [02/Dec/2026:00:00:00 +0900] \x22GET /ok HTTP/1.1\x22 200 1",
        ),
        ("apache-access", r#"a\" [x] \"b"#),
        ("nginx-access", ""),
    ] {
        let line = format!(
            r#"2026-12-02T10:00:01+09:00 local5.info {tag}: 192.0.2.10 - {user} [02/Dec/2026:10:00:00 +0900] "GET /.env HTTP/1.1" 404 162 "-" "curl/8""#
        );
        let rec = Record::parse(&line, "test", None).unwrap();
        let Outcome::Events(events) = parsers.process(&rec) else {
            panic!("読めない: {line}");
        };
        assert_eq!(events[0].attrs["path"], "/.env", "{line}");
        assert_eq!(events[0].attrs["status"], 404, "{line}");
        assert_eq!(events[0].ts.unix_timestamp(), 1_796_173_200, "{line}");
    }
}
