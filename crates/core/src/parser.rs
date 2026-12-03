//! 本文を解析するプラグインの trait。
//!
//! ファイルの追従、チェックポイント、バッチ書き込みは本体が受け持つ。パーサーは
//! 「外枠を分けた 1 行を受け取り、正規化イベントを返す」だけの純粋な変換にする。

use thiserror::Error;

use crate::envelope::{Envelope, EnvelopeError};
use crate::event::LogEvent;

/// 外枠を分けた 1 行と、その行がどこから来たか。
#[derive(Debug, Clone)]
pub struct Record<'a> {
    /// 生の行 (行末の改行は除く)
    pub raw: &'a str,
    pub env: Envelope<'a>,
    /// パイプライン名
    pub source: &'a str,
    /// 発生ホスト (設定で与える。行の外枠にホスト名は無い)
    pub host: Option<&'a str>,
    /// パイプラインが形式を決めているとき、そのパーサーの id。プログラム名では選ばない
    pub format: Option<&'a str>,
}

impl<'a> Record<'a> {
    pub fn parse(
        raw: &'a str,
        source: &'a str,
        host: Option<&'a str>,
    ) -> Result<Self, EnvelopeError> {
        let raw = raw.trim_end_matches(['\n', '\r']);
        Ok(Record {
            raw,
            env: Envelope::parse(raw)?,
            source,
            host,
            format: None,
        })
    }

    /// パイプラインが決めた形式 (パーサーの id) を付ける
    pub fn with_format(mut self, format: Option<&'a str>) -> Self {
        self.format = format;
        self
    }

    /// `時刻 facility.severity ` のあとの全部 (タグと本文)。タグの無い機器の行はここから読む
    pub fn body(&self) -> &'a str {
        self.raw.splitn(3, ' ').nth(2).unwrap_or("")
    }
}

/// 解析の失敗。その行は `parse_errors` に生のまま残し、取り込みは止めない。
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{0}")]
pub struct ParseError(pub String);

impl ParseError {
    pub fn new(reason: impl Into<String>) -> Self {
        ParseError(reason.into())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldType {
    Ip,
    Port,
    String,
    Number,
    Bool,
}

/// パーサーが `attrs` に入れる項目の宣言。フィルタ UI、API、MCP の説明はここから作る。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldSpec {
    pub name: &'static str,
    pub ty: FieldType,
    pub description: &'static str,
}

pub trait Parser: Send + Sync {
    /// `LogEvent::kind` に入る id
    fn id(&self) -> &'static str;
    fn version(&self) -> &'static str;
    /// 扱うプログラム名 (= Mac 側のファイル名 `<プログラム名>.log`)。本体はここに挙がったファイルだけ読む
    fn programs(&self) -> &'static [&'static str];
    /// この行を扱うか。既定はプログラム名の一致
    fn matches(&self, rec: &Record<'_>) -> bool {
        self.programs().contains(&rec.env.program)
    }
    /// 空の `Vec` は「正しく読めたが記録しない行」
    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError>;
    /// `attrs` に入れる項目
    fn fields(&self) -> &'static [FieldSpec];
}

/// 1 行を処理した結果
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    Events(Vec<LogEvent>),
    /// どのパーサーも扱わない行
    Unmatched,
    /// 扱うはずのパーサーが読めなかった行
    Error {
        parser: &'static str,
        error: ParseError,
    },
}

/// 登録されたパーサーの集まり。先に登録したものが優先される。
#[derive(Default)]
pub struct ParserSet {
    parsers: Vec<Box<dyn Parser>>,
}

impl ParserSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with(mut self, parser: impl Parser + 'static) -> Self {
        self.parsers.push(Box::new(parser));
        self
    }

    pub fn with_boxed(mut self, parser: Box<dyn Parser>) -> Self {
        self.parsers.push(parser);
        self
    }

    /// この id のパーサーがあるか
    pub fn has(&self, id: &str) -> bool {
        self.iter().any(|p| p.id() == id)
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Parser> {
        self.parsers.iter().map(Box::as_ref)
    }

    /// どれかのパーサーが扱うプログラム名か
    pub fn handles_program(&self, program: &str) -> bool {
        self.iter().any(|p| p.programs().contains(&program))
    }

    pub fn process(&self, rec: &Record<'_>) -> Outcome {
        let parser = match rec.format {
            // パイプラインが形式を決めていれば、その id のパーサーだけを使う
            Some(id) => self.iter().find(|p| p.id() == id),
            None => self.iter().find(|p| p.matches(rec)),
        };
        match parser {
            None => Outcome::Unmatched,
            Some(p) => match p.parse(rec) {
                // rsyslog がまとめた行は、まとめられた回数だけ同じイベントにする
                Ok(events) if rec.env.repeat > 1 => Outcome::Events(
                    (0..rec.env.repeat)
                        .flat_map(|_| events.iter().cloned())
                        .collect(),
                ),
                Ok(events) => Outcome::Events(events),
                Err(error) => Outcome::Error {
                    parser: p.id(),
                    error,
                },
            },
        }
    }
}
