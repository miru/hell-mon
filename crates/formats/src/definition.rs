//! 定義ファイルの形 (TOML をそのまま受ける型)。知らないキーは書きまちがいとして断る。

use std::collections::BTreeMap;

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// `LogEvent::kind` に入る id。パイプラインの `format` にもこれを書く
    pub id: String,
    #[serde(default = "default_version")]
    pub version: String,
    /// 人が読むための説明 (動きには関わらない)
    #[allow(dead_code)]
    #[serde(default)]
    pub description: String,
    /// プログラム名で選ぶときの名前 (`<プログラム名>.log`)。パイプラインが `format` で決めるなら空でよい
    #[serde(default)]
    pub programs: Vec<String>,
    #[serde(default)]
    pub input: Input,
    pub extract: Extract,
    pub time: Option<Time>,
    #[serde(default)]
    pub unmatched: Unmatched,
    /// 値を必ず隠す項目 (取り出した項目の名前)
    #[serde(default)]
    pub secrets: Vec<String>,
    /// `attrs` に入れる項目の型と説明
    #[serde(default)]
    pub attr: BTreeMap<String, Attr>,
    #[serde(default, rename = "variant")]
    pub variants: Vec<Variant>,
}

fn default_version() -> String {
    "1".to_owned()
}

/// 行のどこを読むか
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Input {
    /// `時刻 facility.severity ` のあとの全部 (タグも含む)
    #[default]
    Body,
    /// タグのあとの本文だけ
    Message,
}

/// 形式に合わない行、どの variant にも合わない行をどうするか
#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Unmatched {
    /// 読めなかった行として残す
    #[default]
    Error,
    /// 記録しない
    Skip,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extract {
    pub method: Method,
    /// `regex` のときの正規表現。名前つきキャプチャが項目になる
    pub pattern: Option<String>,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Method {
    Kv,
    Regex,
    Json,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Time {
    /// エポックからの時刻が入った項目。無ければ外枠の時刻を使う
    pub epoch: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Attr {
    /// 取り出した項目の名前。書かなければ attr の名前と同じ
    pub from: Option<String>,
    #[serde(default, rename = "type")]
    pub ty: AttrType,
    #[serde(default)]
    pub description: String,
}

#[derive(Debug, Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AttrType {
    #[default]
    String,
    Number,
    Bool,
    Ip,
    Port,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Variant {
    /// 誤りを伝えるときの名前
    pub name: Option<String>,
    /// 項目の値がすべて合えば、この variant を使う。値を配列にすると「どれか」
    #[serde(default)]
    pub when: BTreeMap<String, OneOrMany>,
    /// 項目にもう 1 つ正規表現をかける。合わなければ次の variant に進む
    pub pattern: Option<Pattern>,
    /// 読むが記録しない
    #[serde(default)]
    pub skip: bool,
    pub action: Option<Pick>,
    pub severity: Option<Pick>,
    /// 発生ホストが入った項目。無ければパイプラインの `host`
    pub host: Option<String>,
    pub src_ip: Option<String>,
    pub src_port: Option<String>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<String>,
    pub proto: Option<String>,
    #[serde(default)]
    pub attrs: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl OneOrMany {
    pub fn into_vec(self) -> Vec<String> {
        match self {
            OneOrMany::One(v) => vec![v],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pattern {
    pub field: String,
    pub regex: String,
}

/// action と severity の決め方。`value` (決まった値) か、`field` (項目の値を `map` で読み替える)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pick {
    pub value: Option<String>,
    pub field: Option<String>,
    #[serde(default)]
    pub map: BTreeMap<String, String>,
    /// `map` に無い値、項目が無いときの値
    pub default: Option<String>,
}
