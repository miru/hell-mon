use hell_mon_core::testing::check_fixtures;
use hell_mon_core::ParserSet;

#[test]
fn fixtures() {
    let parsers = ParserSet::new()
        .with(hell_mon_reader_webscan::WebscanParser)
        .with(hell_mon_reader_webscan::WebscanBanParser)
        .with(hell_mon_reader_webscan::PortscanBanParser);
    check_fixtures(&parsers, concat!(env!("CARGO_MANIFEST_DIR"), "/fixtures"));
}
