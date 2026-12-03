//! リーダー共通のフィクスチャテスト。
//!
//! `fixtures/<名前>.log` の各行を解析し、結果を `fixtures/<名前>.expected.json` と比べる。
//! 期待値は 1 行につき 1 要素で、`events` (生の行を除いたイベント)、`unmatched`、`error` のどれか。
//! 期待値を作り直すときは `UPDATE_FIXTURES=1 cargo test` を実行し、差分を目で確かめる。

use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::parser::{Outcome, ParserSet, Record};

pub const FIXTURE_SOURCE: &str = "fixture";
pub const FIXTURE_HOST: &str = "helium";

/// `dir` の下のすべての `*.log` を確かめる。食い違いがあれば panic する。
pub fn check_fixtures(parsers: &ParserSet, dir: impl AsRef<Path>) {
    check_fixtures_as(parsers, dir, None)
}

/// [`check_fixtures`] と同じ。`format` があれば、パイプラインがその形式を決めているものとして読む。
pub fn check_fixtures_as(parsers: &ParserSet, dir: impl AsRef<Path>, format: Option<&str>) {
    let dir = dir.as_ref();
    let mut logs: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .filter(|p| p.extension().is_some_and(|ext| ext == "log"))
        .collect();
    logs.sort();
    assert!(!logs.is_empty(), "{} に *.log が無い", dir.display());

    for log in logs {
        let text = fs::read_to_string(&log).unwrap();
        let actual = Value::Array(
            text.lines()
                .map(|l| line_result(parsers, l, format))
                .collect(),
        );
        let expected_path = log.with_extension("expected.json");

        if std::env::var_os("UPDATE_FIXTURES").is_some() {
            let mut out = serde_json::to_string_pretty(&actual).unwrap();
            out.push('\n');
            fs::write(&expected_path, out).unwrap();
            continue;
        }

        let expected: Value = serde_json::from_str(
            &fs::read_to_string(&expected_path)
                .unwrap_or_else(|e| panic!("{}: {e}", expected_path.display())),
        )
        .unwrap();
        let (actual, expected) = (actual.as_array().unwrap(), expected.as_array().unwrap());
        assert_eq!(
            actual.len(),
            expected.len(),
            "{}: 行数が期待値と違う",
            log.display()
        );
        for (i, (a, e)) in actual.iter().zip(expected).enumerate() {
            assert_eq!(a, e, "{} の {} 行目", log.display(), i + 1);
        }
    }
}

fn line_result(parsers: &ParserSet, line: &str, format: Option<&str>) -> Value {
    let rec = match Record::parse(line, FIXTURE_SOURCE, Some(FIXTURE_HOST)) {
        Ok(rec) => rec.with_format(format),
        Err(e) => return json!({ "error": format!("envelope: {e}") }),
    };
    match parsers.process(&rec) {
        Outcome::Unmatched => json!({ "unmatched": true }),
        Outcome::Error { parser, error } => json!({ "error": format!("{parser}: {error}") }),
        Outcome::Events(events) => {
            let events: Vec<Value> = events
                .iter()
                .map(|ev| {
                    // 定義ファイルで秘密と宣言した項目だけは、生の行でも隠してある
                    assert!(
                        ev.raw == rec.raw || ev.raw.contains(crate::MASK),
                        "raw は生の行のままにする"
                    );
                    let mut v = serde_json::to_value(ev).unwrap();
                    let obj = v.as_object_mut().unwrap();
                    // 行ごとに同じ値になる項目は期待値から省く
                    obj.remove("raw");
                    obj.remove("source");
                    if ev.host.as_deref() == Some(FIXTURE_HOST) {
                        obj.remove("host");
                    }
                    obj.retain(|_, v| !v.is_null());
                    v
                })
                .collect();
            json!({ "events": events })
        }
    }
}
