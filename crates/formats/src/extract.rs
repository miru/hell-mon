//! 1 行を「項目名と値」の並びにする。

use std::borrow::Cow;
use std::ops::Range;

use hell_mon_core::ParseError;
use regex::Regex;
use serde_json::Value;

/// JSON を平らにするときの深さの上限
const MAX_JSON_DEPTH: usize = 8;
/// 1 行から取り出す項目の数の上限
const MAX_FIELDS: usize = 512;

/// 取り出した 1 つの項目
#[derive(Debug, Clone)]
pub struct Field<'a> {
    pub name: Cow<'a, str>,
    /// 値。`owned` があるときはそちらが本当の値
    pub value: &'a str,
    /// 行をそのまま借りられない値 (エスケープを外した値、JSON の値)
    pub owned: Option<String>,
    /// 生の行の中の位置。分からなければ `None`
    pub span: Option<Range<usize>>,
}

/// 項目の値と、生の行の中の位置
pub struct Source<'f> {
    pub value: &'f str,
    pub span: Option<Range<usize>>,
}

impl Field<'_> {
    fn text(&self) -> &str {
        self.owned.as_deref().unwrap_or(self.value)
    }
}

/// 取り出した項目の集まり。同じ名前が何度も現れたら、最初のものを使う
pub struct Fields<'a> {
    base: Vec<Field<'a>>,
    /// variant の `pattern` が足した項目。同じ名前なら、こちらを先に使う
    pub extra: Vec<Field<'a>>,
}

impl<'a> Fields<'a> {
    pub fn new(base: Vec<Field<'a>>) -> Self {
        Fields {
            base,
            extra: Vec::new(),
        }
    }

    fn find(&self, name: &str) -> Option<&Field<'a>> {
        self.extra.iter().chain(&self.base).find(|f| f.name == name)
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.find(name).map(Field::text)
    }

    /// `pattern` をかける元にする値。行をそのまま借りている値だけ、位置も返す
    pub fn get_source(&self, name: &str) -> Option<Source<'a>> {
        let f = self.base.iter().find(|f| f.name == name)?;
        match &f.owned {
            None => Some(Source {
                value: f.value,
                span: f.span.clone(),
            }),
            // 借りられない値は、位置なしで扱えないので pattern の対象にしない
            Some(_) => None,
        }
    }

    /// 秘密を隠すために、値とその位置を順に返す
    pub fn iter(&self) -> impl Iterator<Item = FieldRef<'_>> {
        self.extra.iter().chain(&self.base).map(|f| FieldRef {
            name: &f.name,
            value: f.text(),
            span: f.span.clone(),
        })
    }
}

pub struct FieldRef<'f> {
    pub name: &'f Cow<'f, str>,
    pub value: &'f str,
    pub span: Option<Range<usize>>,
}

fn is_key_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// `key=value key="value with spaces"` を読む。`=` の無い語は読み飛ばす。
/// 引用符の中では `\"` と `\\` を 1 文字として扱う。
pub fn kv(text: &str, base: Option<usize>) -> Vec<Field<'_>> {
    let bytes = text.as_bytes();
    let mut fields = Vec::new();
    let mut i = 0;
    while i < bytes.len() && fields.len() < MAX_FIELDS {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let key_start = i;
        while i < bytes.len() && is_key_byte(bytes[i]) {
            i += 1;
        }
        if i == key_start || i >= bytes.len() || bytes[i] != b'=' {
            // 項目でない語。次の空白まで飛ばす
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            continue;
        }
        let key = &text[key_start..i];
        i += 1;
        let (start, end, escaped);
        if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            start = i;
            let mut esc = false;
            while i < bytes.len() && bytes[i] != b'"' {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    esc = true;
                    i += 1;
                }
                i += 1;
            }
            end = i.min(bytes.len());
            escaped = esc;
            i = (i + 1).min(bytes.len());
        } else {
            start = i;
            while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            end = i;
            escaped = false;
        }
        let value = &text[start..end];
        fields.push(Field {
            name: Cow::Borrowed(key),
            value,
            owned: escaped.then(|| unescape(value)),
            span: base.map(|b| b + start..b + end),
        });
    }
    fields
}

fn unescape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => match chars.next() {
                Some(next @ ('"' | '\\')) => out.push(next),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            },
            c => out.push(c),
        }
    }
    out
}

/// 名前つきキャプチャを項目にする。合わなければ `None`
pub fn regex<'a>(re: &Regex, text: &'a str, base: Option<usize>) -> Option<Vec<Field<'a>>> {
    let caps = re.captures(text)?;
    Some(
        re.capture_names()
            .flatten()
            .filter_map(|name| {
                let m = caps.name(name)?;
                Some(Field {
                    name: Cow::Owned(name.to_owned()),
                    value: m.as_str(),
                    owned: None,
                    span: base.map(|b| b + m.start()..b + m.end()),
                })
            })
            .collect(),
    )
}

/// 行の中の最初の `{` からを JSON のオブジェクトとして読み、入れ子は `a.b` の名前で平らにする。
/// 配列は JSON の文字列のまま 1 つの値にする。
pub fn json(text: &str) -> Result<Vec<Field<'static>>, ParseError> {
    let start = text
        .find('{')
        .ok_or_else(|| ParseError::new("JSON のオブジェクトが無い"))?;
    let value: Value = serde_json::from_str(&text[start..])
        .map_err(|e| ParseError::new(format!("JSON として読めない: {e}")))?;
    let mut fields = Vec::new();
    flatten(&value, String::new(), 0, &mut fields);
    Ok(fields)
}

fn flatten(value: &Value, prefix: String, depth: usize, out: &mut Vec<Field<'static>>) {
    if out.len() >= MAX_FIELDS {
        return;
    }
    let text = match value {
        Value::Object(map) if depth < MAX_JSON_DEPTH => {
            for (key, child) in map {
                let name = if prefix.is_empty() {
                    key.clone()
                } else {
                    format!("{prefix}.{key}")
                };
                flatten(child, name, depth + 1, out);
            }
            return;
        }
        Value::Null => return,
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    if prefix.is_empty() {
        return;
    }
    out.push(Field {
        name: Cow::Owned(prefix),
        value: "",
        owned: Some(text),
        span: None,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs<'a>(fields: &'a [Field<'a>]) -> Vec<(&'a str, &'a str)> {
        fields.iter().map(|f| (f.name.as_ref(), f.text())).collect()
    }

    #[test]
    fn kv_reads_quoted_and_bare_values() {
        let text = r#"junk: date=2026-12-04 msg="a b=c" empty= q="" esc="say \"hi\" \\" last=1"#;
        let fields = kv(text, Some(10));
        assert_eq!(
            pairs(&fields),
            [
                ("date", "2026-12-04"),
                ("msg", "a b=c"),
                ("empty", ""),
                ("q", ""),
                ("esc", r#"say "hi" \"#),
                ("last", "1"),
            ]
        );
        // 位置は引用符の内側
        let span = fields[1].span.clone().unwrap();
        assert_eq!(&text[span.start - 10..span.end - 10], "a b=c");
    }

    #[test]
    fn kv_survives_broken_lines() {
        assert!(kv("", None).is_empty());
        assert!(kv("no pairs here", None).is_empty());
        assert_eq!(
            pairs(&kv(r#"a="unterminated"#, None)),
            [("a", "unterminated")]
        );
        assert_eq!(pairs(&kv("=x a=1 =", None)), [("a", "1")]);
        assert_eq!(pairs(&kv("日本語=1 k=値", None)), [("k", "値")]);
    }

    #[test]
    fn json_flattens_nested_objects() {
        let fields = json(r#"tag: {"a":1,"b":{"c":"x","d":[1,2]},"n":null}"#).unwrap();
        assert_eq!(pairs(&fields), [("a", "1"), ("b.c", "x"), ("b.d", "[1,2]")]);
        assert!(json("nothing").is_err());
        assert!(json("{broken").is_err());
    }
}
