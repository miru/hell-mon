use hell_mon_core::testing::check_fixtures_as;
use hell_mon_core::ParserSet;

fn builtin() -> ParserSet {
    hell_mon_formats::builtin()
        .into_iter()
        .fold(ParserSet::new(), |set, p| set.with(p))
}

#[test]
fn fortigate() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/fortigate");
    check_fixtures_as(&builtin(), dir, Some("fortigate"));
}

#[test]
fn arista_eos() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures/arista-eos");
    check_fixtures_as(&builtin(), dir, Some("arista-eos"));
}
