//! hell-audit のレポート (`report-ai.md`) を、見出し、段落、表などの並びに読み直す。
//!
//! 読むのは hell-audit が書く形だけで、Markdown の全部ではない。文は、hell-audit が Markdown や
//! HTML として働かないように書き換えたもの (`\_`、`&lt;` など) を、もとの文字に戻して返す。
//! 秘密らしい所は、戻したあとの文字で探して隠す (`\` が挟まったままでは見つからない)。
//!
//! 文には監査されるサーバーや攻撃者から来た文字列が入る。リンク、画像、HTML としては読まず、
//! 出す側も文字としてだけ扱う。

use hell_mon_core::redact::redact_known;
use serde::Serialize;
use utoipa::ToSchema;

/// AI の見立ての節の見出し
const OPINION: &str = "AI の見立て";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum SpanStyle {
    Plain,
    Strong,
    Code,
}

/// 同じ書き方が続く文字列。もとの文字のままで、エスケープはしていない
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Span {
    pub style: SpanStyle,
    pub text: String,
}

/// 1 行の文
pub type Line = Vec<Span>;

/// レポートの 1 まとまり
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ReportBlock {
    Heading {
        /// 1 から 6
        level: u8,
        text: Vec<Span>,
    },
    Paragraph {
        text: Vec<Span>,
    },
    Table {
        header: Vec<Vec<Span>>,
        rows: Vec<Vec<Vec<Span>>>,
    },
    List {
        items: Vec<Vec<Span>>,
    },
    /// 畳んである一覧
    Details {
        summary: Vec<Span>,
        items: Vec<Vec<Span>>,
    },
}

/// 見立ての節と、ほかの部分
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// `## AI の見立て` の中身 (見出しは除く)。節が無ければ空
    pub opinion: Vec<ReportBlock>,
    /// ほかの部分。いちばん上の表題は除く
    pub rest: Vec<ReportBlock>,
}

pub fn parse(markdown: &str) -> Report {
    let mut report = Report::default();
    let mut in_opinion = false;
    for block in blocks(markdown) {
        if let ReportBlock::Heading { level, text } = &block {
            if *level <= 2 {
                in_opinion = *level == 2 && plain(text) == OPINION;
                if in_opinion || *level == 1 {
                    continue;
                }
            }
        }
        if in_opinion {
            report.opinion.push(block);
        } else {
            report.rest.push(block);
        }
    }
    report
}

/// 1 行ずつの文にする。AI に渡すときに使う
pub fn lines(blocks: &[ReportBlock]) -> Vec<String> {
    let mut out = Vec::new();
    let row = |cells: &[Line]| {
        let cells: Vec<String> = cells.iter().map(|c| plain(c)).collect();
        cells.join(" | ")
    };
    let item = |line: &Line| format!("- {}", plain(line));
    for block in blocks {
        match block {
            ReportBlock::Heading { level, text } => {
                out.push(format!("{} {}", "#".repeat((*level).into()), plain(text)));
            }
            ReportBlock::Paragraph { text } => out.push(plain(text)),
            ReportBlock::Table { header, rows } => {
                out.push(row(header));
                out.extend(rows.iter().map(|r| row(r)));
            }
            ReportBlock::List { items } => out.extend(items.iter().map(item)),
            ReportBlock::Details { summary, items } => {
                out.push(plain(summary));
                out.extend(items.iter().map(item));
            }
        }
    }
    out
}

fn plain(line: &[Span]) -> String {
    line.iter().map(|s| s.text.as_str()).collect()
}

fn blocks(markdown: &str) -> Vec<ReportBlock> {
    let mut out = Vec::new();
    let mut lines = markdown.lines().peekable();
    while let Some(line) = lines.next() {
        // 図は別のファイルで、ここでは出さない。文の中の `!` は `\!` と書かれるので、紛れない
        if line.trim().is_empty() || line.starts_with("![") {
            continue;
        }
        if let Some((level, text)) = heading(line) {
            out.push(ReportBlock::Heading {
                level,
                text: inline(text),
            });
        } else if line.starts_with('|') {
            let header = cells(line);
            let mut rows = Vec::new();
            while let Some(line) = lines.next_if(|l| l.starts_with('|')) {
                if !is_rule(line) {
                    rows.push(cells(line));
                }
            }
            out.push(ReportBlock::Table { header, rows });
        } else if let Some(text) = line.strip_prefix("- ") {
            let mut items = vec![inline(text)];
            while let Some(line) = lines.next_if(|l| l.starts_with("- ")) {
                items.push(inline(&line[2..]));
            }
            out.push(ReportBlock::List { items });
        } else if let Some(summary) = line.strip_prefix("<details><summary>") {
            let mut items = Vec::new();
            for line in lines.by_ref().take_while(|l| l.trim() != "</details>") {
                if !line.trim().is_empty() {
                    items.push(inline(line.strip_prefix("- ").unwrap_or(line)));
                }
            }
            out.push(ReportBlock::Details {
                summary: inline(summary.trim_end_matches("</summary>")),
                items,
            });
        } else {
            out.push(ReportBlock::Paragraph { text: inline(line) });
        }
    }
    out
}

fn heading(line: &str) -> Option<(u8, &str)> {
    let text = line.trim_start_matches('#');
    let level = u8::try_from(line.len() - text.len()).ok()?;
    let text = text.strip_prefix(' ')?;
    (1..=6).contains(&level).then_some((level, text))
}

/// 表の見出しと中身の間の線 (`| --- | --- |`)
fn is_rule(line: &str) -> bool {
    line.contains("---") && line.chars().all(|c| matches!(c, '|' | '-' | ':' | ' '))
}

/// 表の 1 行を、列に分ける。`\|` は文の中の縦棒
fn cells(line: &str) -> Vec<Line> {
    let line = line.trim().trim_start_matches('|');
    let mut out = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (at, c) in line.char_indices() {
        match c {
            _ if escaped => escaped = false,
            '\\' => escaped = true,
            '|' => {
                out.push(inline(line[start..at].trim()));
                start = at + 1;
            }
            _ => {}
        }
    }
    // 行の終わりの縦棒のあとは、列ではない
    if !line[start..].trim().is_empty() {
        out.push(inline(line[start..].trim()));
    }
    out
}

/// 太字とコードを分け、エスケープをもとの文字に戻す
fn inline(text: &str) -> Line {
    let mut out: Line = Vec::new();
    let mut push = |style, text: &mut String| {
        if !text.is_empty() {
            let raw = std::mem::take(text);
            out.push(Span {
                style,
                text: redact_known(&raw).into_owned(),
            });
        }
    };
    let mut style = SpanStyle::Plain;
    let mut buf = String::new();
    let mut rest = text;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        rest = match c {
            '\\' => match after.chars().next().filter(char::is_ascii_punctuation) {
                Some(next) => {
                    buf.push(next);
                    &after[1..]
                }
                None => {
                    buf.push(c);
                    after
                }
            },
            '*' if after.starts_with('*') => {
                push(style, &mut buf);
                style = match style {
                    SpanStyle::Strong => SpanStyle::Plain,
                    _ => SpanStyle::Strong,
                };
                &after[1..]
            }
            '`' => match after.split_once('`') {
                Some((code, after)) => {
                    push(style, &mut buf);
                    push(SpanStyle::Code, &mut code.to_owned());
                    after
                }
                None => {
                    buf.push(c);
                    after
                }
            },
            '&' => match entity(after) {
                Some((decoded, after)) => {
                    buf.push(decoded);
                    after
                }
                None => {
                    buf.push(c);
                    after
                }
            },
            _ => {
                buf.push(c);
                after
            }
        };
    }
    push(style, &mut buf);
    out
}

/// `&` のあとが hell-audit の使う文字参照なら、その文字と残り
fn entity(after: &str) -> Option<(char, &str)> {
    [
        ("lt;", '<'),
        ("gt;", '>'),
        ("amp;", '&'),
        ("#64;", '@'),
        ("#58;", ':'),
        ("#46;", '.'),
    ]
    .into_iter()
    .find_map(|(name, c)| Some((c, after.strip_prefix(name)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(style: SpanStyle, text: &str) -> Span {
        Span {
            style,
            text: text.into(),
        }
    }

    #[test]
    fn escapes_become_the_original_letters() {
        for (raw, want) in [
            (r"security\_updates\_pending", "security_updates_pending"),
            (r"\[hell-portscan\] \*\*x\*\*", "[hell-portscan] **x**"),
            (r"\!\[x\](http&#58;//a)", "![x](http://a)"),
            (
                "&lt;b&gt; &amp;lt; root&#64;x www&#46;a",
                "<b> &lt; root@x www.a",
            ),
            // hell-audit が書かない形は、そのまま文字にする
            ("&copy; &#0; a ` b \\", "&copy; &#0; a ` b \\"),
            (
                "<img src=x>[a](javascript:1)",
                "<img src=x>[a](javascript:1)",
            ),
            (r"C:\dir", r"C:\dir"),
        ] {
            assert_eq!(inline(raw), [span(SpanStyle::Plain, want)], "{raw}");
        }
        assert!(inline("").is_empty());
    }

    #[test]
    fn strong_and_code_are_kept_apart() {
        assert_eq!(
            inline(r"**原因:** web1 `cve/a_b` (\*)"),
            [
                span(SpanStyle::Strong, "原因:"),
                span(SpanStyle::Plain, " web1 "),
                span(SpanStyle::Code, "cve/a_b"),
                span(SpanStyle::Plain, " (*)"),
            ]
        );
    }

    #[test]
    fn tables_keep_empty_cells_and_bars_in_text() {
        let table = blocks("| a | b | c |\n| --- | --- | --- |\n| 1 \\| 2 |  | x |\n\n次");
        let text = |t: &str| vec![span(SpanStyle::Plain, t)];
        assert_eq!(
            table,
            [
                ReportBlock::Table {
                    header: vec![text("a"), text("b"), text("c")],
                    rows: vec![vec![text("1 | 2"), vec![], text("x")]],
                },
                ReportBlock::Paragraph { text: text("次") },
            ]
        );
    }

    #[test]
    fn only_the_opinion_section_is_taken_out() {
        let report = parse(
            "# 題\n\n前\n\n![図](d.svg)\n\n## AI の見立て\n\n意見\n\n### 結論\n\n- a\n- b\n\n\
             ## web1\n\n<details><summary>info 1 件</summary>\n\n- `x/y` z\n\n</details>\n\nあと\n",
        );
        assert_eq!(lines(&report.opinion), ["意見", "### 結論", "- a", "- b"]);
        assert_eq!(
            lines(&report.rest),
            ["前", "## web1", "info 1 件", "- x/y z", "あと"]
        );
        // 文の中の `#` は `\#` と書かれるので、節の見出しにはならない
        let fake = parse("## web1\n\n\\## AI の見立て\n\nにせもの\n");
        assert!(fake.opinion.is_empty());
    }

    #[test]
    fn secrets_are_hidden_after_the_escapes_are_removed() {
        let line = inline(r"ghp\_abcdefghijklmnopqrstuvwxyz0123456789");
        assert!(!plain(&line).contains("abcdef"), "{line:?}");
    }

    #[test]
    fn broken_text_does_not_stop_the_reader() {
        for text in [
            "|",
            "||||",
            "**",
            "`",
            "<details><summary>",
            "#",
            "- ",
            "\\",
            "&",
        ] {
            let _ = parse(&format!("## AI の見立て\n{text}\n{text}"));
        }
    }
}
