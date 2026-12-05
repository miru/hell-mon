//! 取り込み: ファイルを見つけ、続きから読み、解析して保存する。

use std::ops::AddAssign;

use anyhow::{Context, Result};
use hell_mon_core::{redact, Outcome, ParserSet, Record};

use crate::config::Pipeline;
use crate::source::{discover, discover_hosts, LineReader, LogFile};
use crate::store::{Batch, EventStore, ParseFailure};

/// 1 回のトランザクションにまとめる行数
pub const BATCH_LINES: usize = 1000;
/// これより長い行は解析せず、先頭だけを (秘密らしい部分を隠して) `parse_errors` に残す
pub const MAX_LINE_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    /// 読んだ行
    pub lines: u64,
    /// 保存したイベント
    pub events: u64,
    /// どのパーサーも扱わなかった行 (正しく読めて記録しなかった行を含む)
    pub skipped: u64,
    /// 解析に失敗して `parse_errors` に残した行
    pub failures: u64,
}

impl AddAssign for Stats {
    fn add_assign(&mut self, other: Self) {
        self.lines += other.lines;
        self.events += other.events;
        self.skipped += other.skipped;
        self.failures += other.failures;
    }
}

/// パイプラインのすべてのファイルを、前回の続きから今ある終わりまで読む。
pub async fn run_once(
    pipeline: &Pipeline,
    parsers: &ParserSet,
    store: &impl EventStore,
) -> Result<Stats> {
    // 形式を決めたパイプラインは、ファイル名に関わらずすべて読む
    let wanted = |program: &str| pipeline.format.is_some() || parsers.handles_program(program);
    let files = if pipeline.per_host {
        discover_hosts(&pipeline.root, wanted)
    } else {
        discover(&pipeline.root, wanted)
    }
    .with_context(|| format!("{} を読めない", pipeline.root.display()))?;
    let mut total = Stats::default();
    for file in &files {
        total += ingest_file(pipeline, file, parsers, store)
            .await
            .with_context(|| format!("{} の取り込みに失敗", file.path.display()))?;
    }
    Ok(total)
}

async fn ingest_file(
    pipeline: &Pipeline,
    file: &LogFile,
    parsers: &ParserSet,
    store: &impl EventStore,
) -> Result<Stats> {
    let start = store
        .checkpoint(&pipeline.name, &file.key)
        .await?
        .unwrap_or(0);
    // 読み終えた古いファイルは開かずに済ませる
    if start > 0 && std::fs::metadata(&file.path)?.len() == start {
        return Ok(Stats::default());
    }
    let mut reader = LineReader::open(&file.path, start)?;
    if reader.offset() < start {
        tracing::warn!(file = %file.key, "ファイルが短くなっていたので先頭から読み直す");
    }

    let mut total = Stats::default();
    loop {
        let mut batch = Batch {
            pipeline: pipeline.name.clone(),
            file: file.key.clone(),
            offset: reader.offset(),
            ..Batch::default()
        };
        let mut stats = Stats::default();
        while (stats.lines as usize) < BATCH_LINES {
            let Some(line) = reader.next_line()? else {
                break;
            };
            batch.offset = line.end_offset;
            stats.lines += 1;
            process_line(pipeline, file, parsers, &line.text, &mut batch, &mut stats);
        }
        if stats.lines == 0 {
            break;
        }
        store.commit(&batch).await?;
        total += stats;
    }
    Ok(total)
}

fn process_line(
    pipeline: &Pipeline,
    file: &LogFile,
    parsers: &ParserSet,
    line: &str,
    batch: &mut Batch,
    stats: &mut Stats,
) {
    let mut fail = |parser: &str, reason: String, raw: &str| {
        stats.failures += 1;
        batch.failures.push(ParseFailure {
            parser: parser.to_owned(),
            reason,
            raw: raw.to_owned(),
        });
    };

    if line.len() > MAX_LINE_BYTES {
        let mut end = MAX_LINE_BYTES;
        while !line.is_char_boundary(end) {
            end -= 1;
        }
        fail(
            "envelope",
            format!("行が長すぎる ({} バイト)", line.len()),
            &redact(&line[..end]),
        );
        return;
    }
    // 秘密らしい部分はここで隠す。パーサーも保存先も、隠したあとの行しか見ない
    let line = redact(line);
    let line = line.as_ref();
    // ホストごとに分けた置き場ならフォルダの名前、そうでなければ設定のホスト名
    let host = file.host.as_deref().or(pipeline.host.as_deref());
    let rec = match Record::parse(line, &pipeline.name, host) {
        Ok(rec) => rec.with_format(pipeline.format.as_deref()),
        Err(e) => {
            fail("envelope", e.to_string(), line);
            return;
        }
    };
    match parsers.process(&rec) {
        Outcome::Events(events) if events.is_empty() => stats.skipped += 1,
        Outcome::Events(events) => {
            stats.events += events.len() as u64;
            batch.events.extend(events);
        }
        Outcome::Unmatched => stats.skipped += 1,
        Outcome::Error { parser, error } => fail(parser, error.to_string(), line),
    }
}
