use hell_mon_core::testing::check_fixtures;
use hell_mon_core::ParserSet;

#[test]
fn fixtures() {
    let parsers = ParserSet::new()
        .with(hell_mon_reader_nginx::NginxAccessParser)
        .with(hell_mon_reader_nginx::ApacheAccessParser);
    check_fixtures(&parsers, concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures"));
}
