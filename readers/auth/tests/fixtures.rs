use hell_mon_core::testing::check_fixtures;
use hell_mon_core::ParserSet;

#[test]
fn fixtures() {
    let parsers = ParserSet::new()
        .with(hell_mon_reader_auth::SshdParser::default())
        .with(hell_mon_reader_auth::SudoParser);
    check_fixtures(&parsers, concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures"));
}

/// 実行したディレクトリの名前は、使う人が決められる。` ; ` を入れて、通った sudo を
/// 「拒否された」に見せたり、拒否の理由を書き換えたりできてはいけない
#[test]
fn directory_name_does_not_turn_a_sudo_into_a_denial() {
    use hell_mon_core::parser::{Outcome, Record};
    let read = |msg: &str| {
        let line = format!("2026-12-02T09:01:00+09:00 authpriv.notice sudo: {msg}");
        let rec = Record::parse(&line, "test", None).unwrap();
        let parsers = ParserSet::new().with(hell_mon_reader_auth::SudoParser);
        match parsers.process(&rec) {
            Outcome::Events(mut e) if e.len() == 1 => e.remove(0),
            other => panic!("1 件のイベントでない: {other:?}"),
        }
    };
    let ok = read("miru : TTY=pts/0 ; PWD=/tmp/a ; command not allowed ; USER=root ; COMMAND=/usr/sbin/nft flush ruleset");
    assert_eq!(ok.action.as_deref(), Some("sudo"));
    assert!(!ok.attrs.contains_key("reason"));
    let denied = read("miru : command not allowed ; TTY=pts/0 ; PWD=/tmp/a ; x ; USER=root ; COMMAND=/usr/bin/su -");
    assert_eq!(denied.action.as_deref(), Some("sudo_denied"));
    assert_eq!(denied.attrs["reason"], "command not allowed");
}
