//! 遮断されたアドレスの検索。どの範囲を、いつから、いつまで、なぜ遮断したかを 1 件ずつにまとめる。
//!
//! 遮断の表は持たず、問い合わせのたびに `events` から組み立てる。もとになるログは次のとおり。
//! 画面からの手動の遮断と解除だけは、命じた記録 (`block_orders`、[`crate::control`]) から組み立てる。
//!
//! - webscan: `webscan-ban` の登録の記録 (`ban`、`net`、`restore`)
//! - portscan: nftables の `[nft portscan ban]` と `[nft portscan net]`。繰り返す相手の遮断を延ばすサーバーでは、
//!   `hell-defense-portscan-ban` の登録の記録も (長さと回数はこちらにある)
//! - scanblock / geoblock: 期限の無い一覧。登録の記録はログに無いので、実際に捨てた相手を出す
//! - 手での解除: sudo の `nft delete element` と `nft flush set`、`hell-defense-manual`
//!
//! nftables の今の中身は見ていない。解除の予定は「登録の時刻 + 遮断の長さ」からの推定で、
//! ログに書かれた長さと、起動し直したときの記録 (`restore` の残り秒数) があればそれに合わせる。再起動で消えたまま
//! 戻らない portscan の登録や、sudo を通さない解除は、ログに残らないので分からない。

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::Result;
use hell_mon_core::redact;
use ipnet::IpNet;
use serde::Serialize;
use serde_json::Value;
use sqlx::{QueryBuilder, Row, Sqlite};
use utoipa::ToSchema;

use crate::control::{explain, BLOCK_HOURS};
use crate::prior_use::PriorUse;
use crate::query::{rfc3339_millis, Invalid, Queries, TimeRange, NO_GEOIP};

macro_rules! invalid {
    ($($arg:tt)*) => {
        return Err(anyhow::Error::new(Invalid(format!($($arg)*))))
    };
}

/// 1 回に返す件数の上限
pub const MAX_LIMIT: i64 = 1000;
/// 設定で選べる遮断の長さ (時間)
pub const HOURS_RANGE: std::ops::RangeInclusive<u32> = 1..=720;

const SECOND: i64 = 1000;
const MINUTE: i64 = 60 * SECOND;
const HOUR: i64 = 60 * MINUTE;
/// これより短い間に同じ相手の登録が続いたら、同じ登録が重ねて書かれたとみなす
const SAME_BAN: i64 = MINUTE;
/// 自動遮断の長さの上限 (hell-audit の role と同じ 30 日)。ログのこれより大きい値は使わない
const LONGEST_BAN: i64 = 30 * 24 * HOUR;
/// webscan が数える時間の上限 (hell-audit の role の設定の上限)
const LONGEST_WINDOW: i64 = 7 * 24 * HOUR;
/// 自動遮断から外した相手がまた登録されてから、サーバーが外すまで (hell-defense-manual の見回りの間隔)
const RELEASED_AFTER: i64 = 15 * SECOND;
/// 理由を探すときに、登録のあとの記録をどこまで含めるか (ログの時刻は前後する)
const AFTER: i64 = 5 * SECOND;
/// 理由に出すパス、ルール、アドレスの数と、文字列の長さの上限
const MAX_DETAILS: usize = 5;
const MAX_PORTS: usize = 20;
const MAX_TEXT: usize = 300;
/// 誤検知かもしれない遮断の原因を数えるときに、理由を調べる遮断の数 (新しい順) と、返す原因の数
const MAX_CAUSE_BLOCKS: usize = 200;
const MAX_CAUSES: usize = 20;
/// CRS の、点数の合計で止めるだけのルール。何に当たったかは、同じ要求のほかのルールで分かる
const SCORE_RULES: [&str; 2] = ["949110", "959100"];

/// 遮断した仕組み
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Mechanism {
    /// Web の探査や攻撃 (nginx の印と ModSecurity) による自動遮断
    Webscan,
    /// 閉じたポートの走査による自動遮断
    Portscan,
    /// 過去に止めた相手一覧。サーバーのファイアウォールが止めた相手と、人が決めた相手。
    /// 外で配られている既知のスキャナーの一覧ではない
    Scanblock,
    /// 国ごとの割り当て範囲の一覧
    Geoblock,
    /// 管理者が画面から遮断した
    Manual,
}

impl Mechanism {
    pub const ALL: [Mechanism; 5] = [
        Mechanism::Webscan,
        Mechanism::Portscan,
        Mechanism::Scanblock,
        Mechanism::Geoblock,
        Mechanism::Manual,
    ];
    /// 振る舞いを見て自動で登録し、期限で外れるもの
    pub const AUTO: [Mechanism; 2] = [Mechanism::Webscan, Mechanism::Portscan];

    pub(crate) fn name(self) -> &'static str {
        match self {
            Mechanism::Webscan => "webscan",
            Mechanism::Portscan => "portscan",
            Mechanism::Scanblock => "scanblock",
            Mechanism::Geoblock => "geoblock",
            Mechanism::Manual => "manual",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }
}

/// 遮断の広さ
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BlockScope {
    /// 1 つのアドレス (個別)
    Address,
    /// まとまり (IPv4 は /24、IPv6 は /64)
    Net,
    /// 一覧による遮断。一覧にどの広さで載っているかは、ログからは分からない
    List,
}

/// 今の状態
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum BlockStatus {
    /// 遮断中 (解除の予定がまだ来ていない)
    Active,
    /// 期限が来て外れた
    Expired,
    /// 期限の前に手で外した
    Lifted,
    /// 期限の前に同じ相手がもう一度登録された (途中で登録が消えていた)
    Replaced,
    /// 期限の無い一覧にある
    Listed,
    /// 手動の遮断を命じたが、サーバーが断ったか、送れなかった
    Failed,
    /// 手動の遮断を命じたが、答えが無く、効いたか分からない
    Unknown,
}

impl BlockStatus {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "active" => BlockStatus::Active,
            "expired" => BlockStatus::Expired,
            "lifted" => BlockStatus::Lifted,
            "replaced" => BlockStatus::Replaced,
            "listed" => BlockStatus::Listed,
            "failed" => BlockStatus::Failed,
            "unknown" => BlockStatus::Unknown,
            _ => return None,
        })
    }
}

/// 当たった ModSecurity のルール
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct RuleHit {
    pub rule_id: Option<String>,
    pub msg: Option<String>,
    pub uri: Option<String>,
}

/// 遮断した理由。`text` は決まった言葉と数だけで作り、ログの文字列は入れない。
/// `paths` と `rules` はログの文字列 (外から来たもの)
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlockReason {
    /// `probe` `trap` `bad` `waf` `attack` `notfound` (webscan の印)、`net` (同じ /24 から続いた)、
    /// `portscan` `portscan_net` `scanblock` `geoblock` `manual`、分からなければ `unknown`
    pub code: String,
    /// 日本語の説明
    pub text: String,
    /// 遮断までに数えた回数 (webscan)。`text` に「違うパスで」とあるときは、違うパスの数
    pub hits: Option<i64>,
    /// 続けて何回目の遮断か (webscan と portscan)。繰り返す相手の遮断を延ばすサーバーだけが書く
    pub times: Option<i64>,
    /// /24 ごと遮断するまでに遮断した送信元の数 (webscan)
    pub sources: Option<i64>,
    /// 遮断の前に狙われた宛先ポート。ログに残ったものだけ
    pub ports: Vec<i64>,
    /// 遮断の前に要求されたパス。新しい順に 5 つまで
    pub paths: Vec<String>,
    /// 遮断の前に当たった ModSecurity のルール。5 つまで
    pub rules: Vec<RuleHit>,
    /// まとまりごと遮断したとき、もとになった送信元。5 つまで
    pub addresses: Vec<String>,
}

/// 一覧による遮断で、実際に捨てた通信
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Drops {
    /// `in` (受信) か `out` (送信。このサーバーから一覧の相手へ)
    pub direction: String,
    /// 期間の中でログに残った件数。ログは回数を制限しているので、実際はこれより多い
    pub count: i64,
    pub first_seen: String,
    pub last_seen: String,
}

/// 画面から命じた遮断と解除の、誰が、なぜ
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct ManualDetail {
    /// 遮断したユーザーと、そのメモ。自動遮断では null
    pub by: Option<String>,
    pub note: Option<String>,
    /// 画面から解除したユーザーと、そのメモ
    pub ended_by: Option<String>,
    pub ended_note: Option<String>,
    /// 効かなかった理由か、効いたか分からない理由
    pub problem: Option<String>,
}

/// 遮断 1 件。時刻は UTC (RFC 3339)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Block {
    pub mechanism: Mechanism,
    pub scope: BlockScope,
    /// 遮断した相手。1 つのアドレスか、`203.0.113.0/24` のような範囲
    pub target: String,
    /// 範囲の長さ (24 か 64)。個別と一覧では null
    pub prefix: Option<u8>,
    /// 遮断したサーバー
    pub host: Option<String>,
    pub status: BlockStatus,
    /// 遮断した時刻。一覧による遮断では、登録の時刻が分からないので null
    pub blocked_at: Option<String>,
    /// `blocked_at` が、起動し直したときの残り時間から逆算した推定か
    pub blocked_at_estimated: bool,
    /// 解除の予定。一覧による遮断には期限が無いので null。効いていない手動の遮断でも null
    pub expires_at: Option<String>,
    /// 期限の前に外れた時刻。手で外した時刻か、同じ相手がもう一度登録された時刻
    pub ended_at: Option<String>,
    pub reason: BlockReason,
    /// 国のコードと名前、都市 (GeoIP による推定)
    pub country_code: Option<String>,
    pub country: Option<String>,
    pub city: Option<String>,
    /// アドレスを配っている組織の AS 番号と名前。範囲では、先頭のアドレスのもの
    pub asn: Option<u32>,
    pub org: Option<String>,
    /// 一覧による遮断だけにある
    pub drops: Option<Drops>,
    /// 登録を書いたログのイベント。`/events/{id}` で読める
    pub event_id: Option<i64>,
    /// 遮断の前に正常に使えていた記録。あれば誤検知かもしれない (目安で、攻撃者も正常な要求は送れる)。
    /// 一覧による遮断では、いつも空
    pub prior_use: Vec<PriorUse>,
    /// 誰が、なぜ遮断し、解除したか。画面にログインした管理者にだけ返し、ほかでは null
    pub manual: Option<ManualDetail>,
}

/// 遮断の原因と、それによる遮断の数。`msg` と `path` はログの文字列 (外から来たもの)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlockCause {
    /// `reason` の `code` と同じ。いくつもあれば、いちばん新しい遮断のもの (`net` はほかがあれば使わない)
    pub code: String,
    /// 当たった ModSecurity のルール。ルールによる遮断でなければ null
    pub rule_id: Option<String>,
    pub msg: Option<String>,
    /// 要求されたパス (クエリ文字列は除く)。Web の要求でなければ null
    pub path: Option<String>,
    /// この原因が理由にある遮断の数。1 つの遮断に原因がいくつもあれば、それぞれに数える
    pub blocks: i64,
    /// 遮断した相手。新しい順に 5 つまで
    pub targets: Vec<String>,
}

/// 仕組みごとの件数
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlockCount {
    pub mechanism: Mechanism,
    pub count: i64,
}

/// 解除の予定の計算に使った、遮断の長さ (時間)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlockHours {
    pub webscan: u32,
    pub portscan: u32,
}

impl Default for BlockHours {
    /// サーバーの側の既定
    fn default() -> Self {
        BlockHours {
            webscan: 24,
            portscan: 24,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct BlockPage {
    pub range: TimeRange,
    /// 条件に当てはまる件数 (返した数ではない)
    pub total: i64,
    /// 仕組みごとの件数。`mechanism` 以外の条件で数えるので、選んでいない仕組みの件数も分かる。
    /// `manual` は、手動の遮断があるときだけ入る
    pub counts: Vec<BlockCount>,
    /// 新しい順
    pub blocks: Vec<Block>,
    /// 続きがあるときだけ入る。次の呼び出しの `offset` に渡す
    pub next_offset: Option<i64>,
    pub hours: BlockHours,
    /// 当てはまる遮断の原因 (多い順に 20 まで)。`prior_use` で絞ったときだけ入り、
    /// 新しい順に 200 件の遮断から数える
    pub causes: Option<Vec<BlockCause>>,
}

/// アドレスの条件
#[derive(Debug, Clone, PartialEq, Eq)]
enum IpMatch {
    /// このアドレスか範囲と重なる遮断。アドレスなら、それを含む /24 や /64 も当たる
    Net(IpNet),
    /// 書きかけのアドレス。遮断した相手の先頭が同じもの
    Prefix(String),
}

impl IpMatch {
    fn parse(text: &str) -> Result<Self> {
        let text = text.trim();
        if let Ok(ip) = text.parse::<IpAddr>() {
            return Ok(IpMatch::Net(ip.into()));
        }
        if let Ok(net) = text.parse::<IpNet>() {
            return Ok(IpMatch::Net(net.trunc()));
        }
        let prefix = text.strip_suffix('*').unwrap_or(text);
        let usable = !prefix.is_empty()
            && prefix.len() <= 45
            && prefix
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':');
        if !usable {
            invalid!(
                "ip はアドレス (203.0.113.5)、範囲 (203.0.113.0/24)、先頭の部分 (203.0.113.) の\
                 どれかで書く"
            );
        }
        Ok(IpMatch::Prefix(prefix.to_ascii_lowercase()))
    }

    fn matches(&self, net: &IpNet) -> bool {
        match self {
            IpMatch::Net(wanted) => wanted.contains(net) || net.contains(wanted),
            IpMatch::Prefix(prefix) => net.addr().to_string().starts_with(prefix.as_str()),
        }
    }
}

/// 呼び出し側が書いた条件。REST API と MCP が同じ読み方をする
#[derive(Debug, Clone, Default)]
pub struct BlockArgs {
    pub ip: Option<String>,
    pub mechanism: Option<String>,
    pub scope: Option<String>,
    pub status: Option<String>,
    pub host: Option<String>,
    pub country: Option<String>,
    /// 遮断の前に正常に使えていた相手だけにする
    pub prior_use: bool,
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    /// 誰が、なぜ遮断したかも返す。画面にログインした管理者のときだけ
    pub show_orders: bool,
}

/// 確かめたあとの条件
#[derive(Debug, Clone)]
pub struct BlockSearch {
    ip: Option<IpMatch>,
    mechanisms: Vec<Mechanism>,
    scope: Option<BlockScope>,
    status: Option<BlockStatus>,
    host: Option<String>,
    country: Option<String>,
    prior_use: bool,
    limit: usize,
    offset: usize,
    show_orders: bool,
}

impl BlockSearch {
    pub fn new(args: BlockArgs) -> Result<Self> {
        let text =
            |value: Option<String>| value.map(|v| v.trim().to_owned()).filter(|v| !v.is_empty());
        let mechanisms = match text(args.mechanism).as_deref() {
            None | Some("auto") => Mechanism::AUTO.to_vec(),
            Some("all") => Mechanism::ALL.to_vec(),
            Some(list) => {
                let mut out = Vec::new();
                for name in list.split(',') {
                    match Mechanism::parse(name.trim()) {
                        Some(m) => out.push(m),
                        None => invalid!(
                            "mechanism は webscan、portscan、scanblock、geoblock、manual (カンマ区切り) か、\
                             auto、all"
                        ),
                    }
                }
                out
            }
        };
        let scope = match text(args.scope).as_deref() {
            None => None,
            Some("address") => Some(BlockScope::Address),
            Some("net") => Some(BlockScope::Net),
            Some("list") => Some(BlockScope::List),
            Some(_) => invalid!("scope は address (個別)、net (/24 か /64)、list (一覧)"),
        };
        let status = match text(args.status).as_deref() {
            None => None,
            Some(name) => match BlockStatus::parse(name) {
                Some(status) => Some(status),
                None => {
                    invalid!("status は active、expired、lifted、replaced、listed、failed、unknown")
                }
            },
        };
        let country = match text(args.country) {
            Some(code) if code.len() == 2 && code.bytes().all(|b| b.is_ascii_alphabetic()) => {
                Some(code.to_ascii_uppercase())
            }
            Some(_) => invalid!("country は 2 文字の国コードにする (JP、US など)"),
            None => None,
        };
        let offset = args.offset.unwrap_or(0);
        if offset < 0 {
            invalid!("offset は 0 以上");
        }
        Ok(BlockSearch {
            ip: text(args.ip).map(|ip| IpMatch::parse(&ip)).transpose()?,
            mechanisms,
            scope,
            status,
            host: text(args.host),
            country,
            prior_use: args.prior_use,
            limit: args.limit.unwrap_or(100).clamp(1, MAX_LIMIT) as usize,
            offset: offset as usize,
            show_orders: args.show_orders,
        })
    }
}

/// 登録、復元、解除の記録 1 つ
#[derive(Debug, Clone, PartialEq)]
enum Change {
    Ban(Cause),
    /// 起動し直して、残りの時間で登録を戻した。もとの遮断の長さは、書いてあれば (どちらもミリ秒)
    Restore(i64, Option<i64>),
    Lift,
    /// 画面から自動遮断を外した
    Release(Person),
}

/// 画面から命じたユーザーとメモ
#[derive(Debug, Clone, PartialEq, Eq)]
struct Person {
    name: String,
    note: String,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Cause {
    code: &'static str,
    hits: Option<i64>,
    times: Option<i64>,
    sources: Option<i64>,
    /// 数えた時間 (ミリ秒)。書かれていなければ、印ごとの短い時間の規則
    window: Option<i64>,
    /// `hits` が、要求の数でなく、違うパスの数
    distinct: bool,
    /// ログに書かれた遮断の長さ (ミリ秒)
    length: Option<i64>,
    port: Option<i64>,
    event_id: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Lifted(i64),
    Replaced(i64),
}

/// 期限のある遮断 1 件
#[derive(Debug, Clone, PartialEq)]
struct Timed {
    blocked: i64,
    estimated: bool,
    expires: i64,
    end: Option<End>,
    cause: Cause,
    by: Option<Person>,
    ended_by: Option<Person>,
    trouble: Option<Trouble>,
}

/// 手動の遮断が、効いていないか、効いたか分からない。中身は理由の符号
#[derive(Debug, Clone, PartialEq, Eq)]
enum Trouble {
    Failed(String),
    Unknown(String),
}

impl Timed {
    fn new(blocked: i64, expires: i64, cause: Cause) -> Self {
        Timed {
            blocked,
            estimated: false,
            expires,
            end: None,
            cause,
            by: None,
            ended_by: None,
            trouble: None,
        }
    }

    fn active_at(&self, ts: i64) -> bool {
        self.end.is_none() && self.blocked <= ts && ts < self.expires
    }
}

/// 同じサーバーの同じ相手の記録 (古い順) から、遮断を 1 件ずつに分ける。`ttl` は、長さがログに
/// 書かれていない遮断の長さ
fn timeline(changes: impl IntoIterator<Item = (i64, Change)>, ttl: i64) -> Vec<Timed> {
    let mut out: Vec<Timed> = Vec::new();
    for (ts, change) in changes {
        let last = out.last_mut();
        match change {
            Change::Ban(cause) => {
                if let Some(last) = last.filter(|last| last.active_at(ts)) {
                    if ts - last.blocked < SAME_BAN {
                        // portscan は、カーネルと、遮断を延ばすサービスの 2 か所に書かれる。長さは後のほうにある
                        if let Some(length) = cause.length {
                            last.expires = last.blocked + length;
                            last.cause.length = cause.length;
                        }
                        last.cause.times = cause.times.or(last.cause.times);
                        last.cause.port = last.cause.port.or(cause.port);
                        continue;
                    }
                    // 遮断中の相手は捨てられるので、もう一度は登録されない。登録が途中で消えていた
                    last.end = Some(End::Replaced(ts));
                }
                out.push(Timed::new(ts, ts + cause.length.unwrap_or(ttl), cause));
            }
            Change::Restore(remaining, length) => match last {
                // 手で外したあとでも、起動し直すと戻る
                Some(last) => {
                    last.expires = ts + remaining;
                    last.end = None;
                    last.ended_by = None;
                }
                None => {
                    let cause = Cause {
                        code: "unknown",
                        ..Cause::default()
                    };
                    let blocked = (ts + remaining - length.unwrap_or(ttl)).min(ts);
                    out.push(Timed {
                        estimated: true,
                        ..Timed::new(blocked, ts + remaining, cause)
                    });
                }
            },
            Change::Lift => {
                if let Some(last) = last.filter(|last| last.active_at(ts)) {
                    last.end = Some(End::Lifted(ts));
                }
            }
            Change::Release(person) => {
                if let Some(last) = last.filter(|last| last.active_at(ts)) {
                    last.end = Some(End::Lifted(ts));
                    last.ended_by = Some(person);
                }
            }
        }
    }
    out
}

/// 画面から命じた記録 1 つ (`block_orders`)
struct OrderRow {
    action: String,
    host: String,
    net: IpNet,
    seconds: i64,
    person: Person,
    /// 答えを受けた時刻。無ければ命じた時刻
    ts: i64,
    state: String,
    code: String,
}

impl OrderRow {
    /// 効いたと分かっているか。解除では、もう無かったものを含む
    fn took(&self) -> bool {
        matches!(self.state.as_str(), "done" | "not_found")
    }
}

/// 同じサーバーの同じ相手の、手動の遮断と解除 (古い順) から、遮断を 1 件ずつに分ける。
/// 期限は命じたときに決まり、もう一度遮断すると期限を付け替える。`None` はサーバーでの解除
fn manual_timeline<'a>(
    orders: impl IntoIterator<Item = (i64, Option<&'a OrderRow>)>,
) -> Vec<Timed> {
    let mut out: Vec<Timed> = Vec::new();
    for (ts, order) in orders {
        let failed = |t: &Timed| matches!(t.trouble, Some(Trouble::Failed(_)));
        match order {
            Some(order) if order.action == "block" => {
                let cause = Cause {
                    code: "manual",
                    ..Cause::default()
                };
                let mut block = Timed::new(ts, ts + order.seconds * SECOND, cause);
                block.by = Some(order.person.clone());
                if order.took() {
                    let open = out.iter_mut().filter(|t| t.active_at(ts) && !failed(t));
                    open.for_each(|t| t.end = Some(End::Replaced(ts)));
                } else if order.state == "failed" {
                    block.trouble = Some(Trouble::Failed(order.code.clone()));
                } else {
                    block.trouble = Some(Trouble::Unknown(order.code.clone()));
                }
                out.push(block);
            }
            Some(order) if !order.took() => {}
            order => {
                for t in out.iter_mut().filter(|t| t.active_at(ts) && !failed(t)) {
                    t.end = Some(End::Lifted(ts));
                    t.ended_by = order.map(|o| o.person.clone());
                }
            }
        }
    }
    out
}

/// sudo で実行した `nft` の解除
#[derive(Debug, Clone, PartialEq, Eq)]
enum Lifted {
    /// `delete element`: この相手
    Targets(Mechanism, Vec<IpNet>),
    /// `flush set`: この集合のすべて (IPv4 か、範囲の長さ)
    Set(Mechanism, bool, u8),
    /// `hell-defense-manual clear`: 手動の遮断のすべて
    AllManual,
}

/// サーバーで直に動かした `hell-defense-manual` の解除を読む
fn parse_manual_lift(command: &str) -> Vec<Lifted> {
    let words: Vec<&str> = command.split_ascii_whitespace().collect();
    let [program, rest @ ..] = &words[..] else {
        return Vec::new();
    };
    if program.rsplit('/').next() != Some("hell-defense-manual") {
        return Vec::new();
    }
    let net = |text: &str| {
        let ip = text.parse::<IpAddr>().map(IpNet::from).ok();
        ip.or_else(|| text.parse().ok())
    };
    match rest {
        ["clear"] => vec![Lifted::AllManual],
        ["unblock", target] => net(target)
            .map(|n| Lifted::Targets(Mechanism::Manual, vec![n]))
            .into_iter()
            .collect(),
        ["release", target] => net(target)
            .map(|n| Mechanism::AUTO.map(|m| Lifted::Targets(m, vec![n])))
            .into_iter()
            .flatten()
            .collect(),
        _ => Vec::new(),
    }
}

/// `nft delete element inet webscan ban4 { 203.0.113.5, 203.0.113.6 }` を読む。
/// 遮断の集合に触らないコマンドなら空
fn parse_lift(command: &str) -> Vec<Lifted> {
    let mut out = Vec::new();
    if !command_is_nft(command) {
        return parse_manual_lift(command);
    }
    for part in command.split(';') {
        let text = part.replace(['{', '}', ',', '\'', '"', '\\'], " ");
        let words: Vec<&str> = text.split_ascii_whitespace().collect();
        let Some(at) = words
            .windows(2)
            .position(|w| matches!(w, ["delete" | "destroy", "element"] | ["flush", "set"]))
        else {
            continue;
        };
        let [verb, _, _family, table, set, elements @ ..] = &words[at..] else {
            continue;
        };
        let mechanism = match *table {
            name if name.ends_with("webscan") => Mechanism::Webscan,
            name if name.ends_with("portscan") => Mechanism::Portscan,
            _ => continue,
        };
        let (v4, prefix) = match *set {
            "ban4" => (true, 32),
            "ban4n" => (true, 24),
            "ban6" | "ban6n" => (false, 64),
            _ => continue,
        };
        if *verb == "flush" {
            out.push(Lifted::Set(mechanism, v4, prefix));
            continue;
        }
        let targets: Vec<IpNet> = elements
            .iter()
            .filter_map(|word| {
                let addr = word.split('/').next()?.parse::<IpAddr>().ok()?;
                (addr.is_ipv4() == v4).then(|| net_of(addr, prefix))
            })
            .collect();
        if !targets.is_empty() {
            out.push(Lifted::Targets(mechanism, targets));
        }
    }
    out
}

fn command_is_nft(command: &str) -> bool {
    command
        .split_ascii_whitespace()
        .next()
        .is_some_and(|program| program.rsplit('/').next() == Some("nft"))
}

/// アドレスを含む範囲。長さがアドレスの形に合わなければ、アドレスそのもの
fn net_of(addr: IpAddr, prefix: u8) -> IpNet {
    IpNet::new(addr, prefix).map_or_else(|_| addr.into(), |net| net.trunc())
}

fn is_address(net: &IpNet) -> bool {
    net.prefix_len() == net.max_prefix_len()
}

fn clip(text: &str) -> String {
    let text = redact(text);
    if text.chars().count() <= MAX_TEXT {
        return text.into_owned();
    }
    let mut out: String = text.chars().take(MAX_TEXT).collect();
    out.push('…');
    out
}

type Key = (Option<String>, Mechanism, IpNet);
/// ホスト、規則、向き、相手、件数、最初と最後の時刻
type ListedRow = (
    Option<String>,
    String,
    String,
    Option<String>,
    i64,
    i64,
    i64,
);

/// 並べて選ぶまでの形。理由の詳しいところは、返すものだけに付ける
struct Item {
    host: Option<String>,
    mechanism: Mechanism,
    net: IpNet,
    /// 並べる時刻: 遮断した時刻か、最後に捨てた時刻
    at: i64,
    body: Body,
}

enum Body {
    Timed(Box<Timed>),
    Listed {
        direction: String,
        count: i64,
        first: i64,
    },
}

impl Item {
    fn scope(&self) -> BlockScope {
        match &self.body {
            Body::Listed { .. } => BlockScope::List,
            Body::Timed(_) if is_address(&self.net) => BlockScope::Address,
            Body::Timed(_) => BlockScope::Net,
        }
    }

    fn target(&self) -> String {
        if is_address(&self.net) {
            self.net.addr().to_string()
        } else {
            self.net.to_string()
        }
    }

    fn status(&self, now: i64) -> BlockStatus {
        match &self.body {
            Body::Listed { .. } => BlockStatus::Listed,
            Body::Timed(t) if matches!(t.trouble, Some(Trouble::Failed(_))) => BlockStatus::Failed,
            Body::Timed(t) => match t.end {
                Some(End::Lifted(_)) => BlockStatus::Lifted,
                Some(End::Replaced(_)) => BlockStatus::Replaced,
                None if t.expires > now && t.trouble.is_some() => BlockStatus::Unknown,
                None if t.expires > now => BlockStatus::Active,
                None => BlockStatus::Expired,
            },
        }
    }
}

impl Queries {
    /// 期間の中で遮断された相手を、新しい順に。期限のある遮断は登録の時刻、一覧による遮断は
    /// 通信を捨てた時刻が期間に入るものを返す。`now` は今の UNIX 時刻の秒
    pub async fn blocks(
        &self,
        range: TimeRange,
        search: &BlockSearch,
        now: i64,
    ) -> Result<BlockPage> {
        if search.country.is_some() && self.geo().info().is_none() {
            invalid!("{NO_GEOIP}");
        }
        let now = now * SECOND;
        let (from, to) = (range.from * SECOND, range.to * SECOND);
        let timed = self.timed_blocks(from, to).await?;
        let mut items: Vec<Item> = Vec::new();
        for ((host, mechanism, net), blocks) in &timed {
            for block in blocks {
                // 手動の遮断と、繰り返す相手の延びた遮断は長く続くので、期間のどこかで効いていれば出す
                let ended = match block.end {
                    Some(End::Lifted(ts) | End::Replaced(ts)) => ts,
                    None if matches!(block.trouble, Some(Trouble::Failed(_))) => block.blocked,
                    None => block.expires,
                };
                let long = *mechanism == Mechanism::Manual
                    || block.expires - block.blocked > self.ttl(*mechanism);
                let lasting = long && block.blocked < to && ended > from;
                if lasting || (from..to).contains(&block.blocked) {
                    items.push(Item {
                        host: host.clone(),
                        mechanism: *mechanism,
                        net: *net,
                        at: block.blocked,
                        body: Body::Timed(Box::new(block.clone())),
                    });
                }
            }
        }
        items.extend(self.listed_blocks(from, to).await?);

        items.retain(|item| {
            search.ip.as_ref().is_none_or(|ip| ip.matches(&item.net))
                && (search.host.is_none() || search.host == item.host)
                && search.scope.is_none_or(|scope| scope == item.scope())
                && search
                    .status
                    .is_none_or(|status| status == item.status(now))
        });
        if let Some(country) = &search.country {
            let ips: Vec<IpAddr> = items.iter().map(|item| item.net.addr()).collect();
            let mut places = self.geo().lookup_many(&ips).into_iter();
            items.retain(|_| {
                let place = places.next().flatten();
                place.and_then(|p| p.country_code).as_ref() == Some(country)
            });
        }
        if search.prior_use {
            let mut used = Vec::new();
            for item in items {
                if !self.item_prior_use(&item).await?.is_empty() {
                    used.push(item);
                }
            }
            items = used;
        }
        let counts = Mechanism::ALL
            .into_iter()
            .map(|mechanism| BlockCount {
                mechanism,
                count: items.iter().filter(|i| i.mechanism == mechanism).count() as i64,
            })
            // 手動の遮断を使っていなければ、答えの形は前と同じ
            .filter(|c| c.mechanism != Mechanism::Manual || c.count > 0)
            .collect();
        items.retain(|item| search.mechanisms.contains(&item.mechanism));
        items.sort_by(|a, b| {
            (b.at, a.net, &a.host, a.mechanism).cmp(&(a.at, b.net, &b.host, b.mechanism))
        });

        let causes = if search.prior_use {
            Some(self.causes(&items, &timed).await?)
        } else {
            None
        };
        let total = items.len();
        let end = search.offset.saturating_add(search.limit).min(total);
        let page = items.get(search.offset..end).unwrap_or_default();
        let ips: Vec<IpAddr> = page.iter().map(|item| item.net.addr()).collect();
        let origins = self.geo().origins(&ips);
        let mut blocks = Vec::with_capacity(page.len());
        for (item, origin) in page.iter().zip(origins) {
            let scope = item.scope();
            let (reason, drops) = match &item.body {
                Body::Timed(block) => (self.reason(item, block, &timed).await?, None),
                Body::Listed {
                    direction,
                    count,
                    first,
                } => (
                    list_reason(item.mechanism),
                    Some(Drops {
                        direction: direction.clone(),
                        count: *count,
                        first_seen: rfc3339_millis(*first),
                        last_seen: rfc3339_millis(item.at),
                    }),
                ),
            };
            let timed = match &item.body {
                Body::Timed(block) => Some(&**block),
                Body::Listed { .. } => None,
            };
            let status = item.status(now);
            let (asn, org) = origin.network.map(|n| (n.asn, n.org)).unzip();
            let (country_code, country, city) = origin
                .place
                .map(|p| (p.country_code, p.country, p.city))
                .unwrap_or_default();
            blocks.push(Block {
                mechanism: item.mechanism,
                scope,
                target: item.target(),
                prefix: (scope == BlockScope::Net).then(|| item.net.prefix_len()),
                host: item.host.clone(),
                status,
                blocked_at: timed.map(|t| rfc3339_millis(t.blocked)),
                blocked_at_estimated: timed.is_some_and(|t| t.estimated),
                expires_at: timed
                    .filter(|_| status != BlockStatus::Failed)
                    .map(|t| rfc3339_millis(t.expires)),
                ended_at: timed.and_then(|t| t.end).map(|end| match end {
                    End::Lifted(ts) | End::Replaced(ts) => rfc3339_millis(ts),
                }),
                reason,
                country_code,
                country,
                // 範囲の都市は、先頭のアドレスのものでしかない
                city: city.filter(|_| scope != BlockScope::Net),
                asn,
                org: org.flatten(),
                drops,
                event_id: timed.and_then(|t| t.cause.event_id),
                prior_use: self.item_prior_use(item).await?,
                manual: timed.filter(|_| search.show_orders).and_then(manual_detail),
            });
        }
        Ok(BlockPage {
            range,
            total: total as i64,
            counts,
            blocks,
            next_offset: (end < total).then_some(end as i64),
            hours: self.block_hours,
            causes,
        })
    }

    async fn item_prior_use(&self, item: &Item) -> Result<Vec<PriorUse>> {
        match &item.body {
            Body::Timed(block) => {
                let by_waf = matches!(block.cause.code, "waf" | "attack");
                self.prior_use(item.host.as_deref(), item.net, block.blocked, by_waf)
                    .await
            }
            Body::Listed { .. } => Ok(Vec::new()),
        }
    }

    /// 遮断の理由を、ルールとパスごとに数える
    async fn causes(
        &self,
        items: &[Item],
        all: &BTreeMap<Key, Vec<Timed>>,
    ) -> Result<Vec<BlockCause>> {
        let mut found: BTreeMap<_, BlockCause> = BTreeMap::new();
        for item in items.iter().take(MAX_CAUSE_BLOCKS) {
            let Body::Timed(block) = &item.body else {
                continue;
            };
            let reason = self.reason(item, block, all).await?;
            // 同じ遮断の中で同じ原因を 2 度数えない
            let mut seen = Vec::new();
            for (rule_id, msg, path) in causes_of(&reason) {
                // 1 つずつの遮断と、それが続いたための /24 の遮断は、同じ原因にまとめる
                let known = rule_id.is_some() || path.is_some();
                let code = (!known).then(|| reason.code.clone());
                let key = (rule_id.clone(), path.clone(), code);
                if seen.contains(&key) {
                    continue;
                }
                let cause = found.entry(key.clone()).or_insert_with(|| BlockCause {
                    code: reason.code.clone(),
                    rule_id,
                    msg,
                    path,
                    blocks: 0,
                    targets: Vec::new(),
                });
                if cause.code == "net" {
                    cause.code.clone_from(&reason.code);
                }
                cause.blocks += 1;
                push_new(&mut cause.targets, Some(item.target()), MAX_DETAILS);
                seen.push(key);
            }
        }
        let mut causes: Vec<BlockCause> = found.into_values().collect();
        // 同じ数なら、ルールやパスの分かるものを先に
        causes.sort_by_key(|c| {
            (
                std::cmp::Reverse(c.blocks),
                c.rule_id.is_none(),
                c.path.is_none(),
            )
        });
        causes.truncate(MAX_CAUSES);
        Ok(causes)
    }

    /// 画面から命じた遮断と解除 (古い順)。`since` より後のもの
    async fn orders(&self, since: i64) -> Result<Vec<OrderRow>> {
        let rows = sqlx::query(
            "SELECT action, host, target, COALESCE(seconds, 0) AS seconds, note, ordered_by, \
             COALESCE(done_at, ordered_at) AS ts, state, COALESCE(code, '') AS code \
             FROM block_orders WHERE ordered_at >= ? ORDER BY ts, id",
        )
        .bind(since)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let target: String = row.try_get("target")?;
            out.push(OrderRow {
                action: row.try_get("action")?,
                host: row.try_get("host")?,
                net: target.parse()?,
                seconds: row.try_get("seconds")?,
                person: Person {
                    name: row.try_get("ordered_by")?,
                    note: row.try_get("note")?,
                },
                ts: row.try_get("ts")?,
                state: row.try_get("state")?,
                code: row.try_get("code")?,
            });
        }
        Ok(out)
    }

    fn ttl(&self, mechanism: Mechanism) -> i64 {
        let hours = match mechanism {
            Mechanism::Portscan => self.block_hours.portscan,
            _ => self.block_hours.webscan,
        };
        i64::from(hours) * HOUR
    }

    /// 期間より前に始まった、`ttl` より長い遮断のうち、いちばん古い記録の時刻。無ければ、
    /// 前の記録を長くさかのぼって読まなくてよい
    async fn first_long_ban(&self, from: i64, ttl: i64) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar(
            "SELECT MIN(ts) FROM events WHERE kind IN ('webscan_ban', 'portscan_ban') AND action IN ('ban', 'restore') \
             AND ts >= ? AND ts < ? AND attrs ->> '$.seconds' > ?",
        )
        .bind(from - LONGEST_BAN)
        .bind(from - ttl)
        .bind(ttl / SECOND)
        .fetch_one(&self.pool)
        .await?)
    }

    /// 期限のある遮断 (webscan、portscan、手動)。期間より前の登録や、あとの復元と解除も読む
    async fn timed_blocks(&self, from: i64, to: i64) -> Result<BTreeMap<Key, Vec<Timed>>> {
        let ttl = Mechanism::AUTO.map(|m| self.ttl(m)).into_iter().max();
        let ttl = ttl.unwrap_or_default();
        let longest = i64::from(*BLOCK_HOURS.end()) * HOUR;
        let orders = self.orders(from - longest.max(ttl)).await?;
        let mut manual: BTreeMap<Key, Vec<(i64, Option<&OrderRow>)>> = BTreeMap::new();
        for order in orders.iter().filter(|o| o.action != "release") {
            let key = (Some(order.host.clone()), Mechanism::Manual, order.net);
            manual.entry(key).or_default().push((order.ts, Some(order)));
        }
        // 手動の遮断は自動遮断より長く続くので、あるときだけ、サーバーでの解除も長くさかのぼって読む
        let lifts_from = if manual.is_empty() {
            from - ttl
        } else {
            from - longest.max(ttl)
        };
        let start = self.first_long_ban(from, ttl).await?.unwrap_or(from - ttl);
        let lifts_from = lifts_from.min(start);
        let (from, to) = (from - ttl, to.saturating_add(ttl));
        let mut qb = QueryBuilder::<Sqlite>::new("");
        for (i, (condition, from)) in [
            (
                "kind IN ('webscan_ban', 'portscan_ban') AND action IN ('ban', 'ban_net', 'restore')",
                start,
            ),
            ("kind = 'firewall' AND action = 'ban'", from),
            (
                "kind = 'sudo' AND action = 'sudo' AND \
                 (instr(attrs, 'nft') > 0 OR instr(attrs, 'hell-defense-manual') > 0)",
                lifts_from,
            ),
        ]
        .into_iter()
        .enumerate()
        {
            if i > 0 {
                qb.push(" UNION ALL ");
            }
            qb.push(
                "SELECT id, ts, kind, action, host, src_ip, dst_port, attrs FROM events WHERE ",
            )
            .push(condition)
            .push(" AND ts >= ")
            .push_bind(from)
            .push(" AND ts < ")
            .push_bind(to);
        }
        qb.push(" ORDER BY ts, id");

        let mut changes: BTreeMap<Key, Vec<(i64, Change)>> = BTreeMap::new();
        for row in qb.build().fetch_all(&self.pool).await? {
            let ts: i64 = row.try_get("ts")?;
            let kind: String = row.try_get("kind")?;
            let host: Option<String> = row.try_get("host")?;
            let attrs: String = row.try_get("attrs")?;
            let attrs: Value = serde_json::from_str(&attrs).unwrap_or(Value::Null);
            if kind == "sudo" {
                for lifted in parse_lift(attrs["command"].as_str().unwrap_or_default()) {
                    match lifted {
                        Lifted::Targets(Mechanism::Manual, nets) => {
                            for net in nets {
                                let key = (host.clone(), Mechanism::Manual, net);
                                if let Some(list) = manual.get_mut(&key) {
                                    list.push((ts, None));
                                }
                            }
                        }
                        Lifted::AllManual => {
                            for (_, list) in manual.iter_mut().filter(|((h, ..), _)| *h == host) {
                                list.push((ts, None));
                            }
                        }
                        Lifted::Targets(mechanism, nets) => {
                            for net in nets {
                                if let Some(list) = changes.get_mut(&(host.clone(), mechanism, net))
                                {
                                    list.push((ts, Change::Lift));
                                }
                            }
                        }
                        Lifted::Set(mechanism, v4, prefix) => {
                            for ((h, m, net), list) in &mut changes {
                                if *h == host
                                    && *m == mechanism
                                    && net.addr().is_ipv4() == v4
                                    && net.prefix_len() == prefix
                                {
                                    list.push((ts, Change::Lift));
                                }
                            }
                        }
                    }
                }
                continue;
            }
            let src: Option<String> = row.try_get("src_ip")?;
            let Some(src) = src.and_then(|ip| ip.parse::<IpAddr>().ok()) else {
                continue;
            };
            let action: String = row.try_get("action")?;
            let mut cause = Cause {
                event_id: Some(row.try_get("id")?),
                ..Cause::default()
            };
            let (mechanism, net, change) = if kind == "webscan_ban" || kind == "portscan_ban" {
                let portscan = kind == "portscan_ban";
                let prefix = attrs["prefix"].as_u64().and_then(|p| u8::try_from(p).ok());
                let net = prefix.map_or_else(|| src.into(), |p| net_of(src, p));
                let length = attrs["seconds"]
                    .as_i64()
                    .and_then(|s| s.checked_mul(SECOND))
                    .filter(|ms| (1..=LONGEST_BAN).contains(ms));
                let change = if action == "restore" {
                    let remaining = match attrs.get("remaining") {
                        Some(seconds) => seconds.as_i64().and_then(|s| s.checked_mul(SECOND)),
                        None => Some(0),
                    };
                    // ありえない残り時間の行は、期限を決めるのに使わない
                    let Some(remaining) = remaining.filter(|ms| (0..=LONGEST_BAN).contains(ms))
                    else {
                        continue;
                    };
                    Change::Restore(remaining, length)
                } else {
                    cause.length = length;
                    cause.hits = attrs["hits"].as_i64();
                    cause.window = attrs["window"]
                        .as_i64()
                        .and_then(|s| s.checked_mul(SECOND))
                        .filter(|ms| (1..=LONGEST_WINDOW).contains(ms));
                    cause.distinct = matches!(
                        attrs["rule"].as_str(),
                        Some("probe_slow" | "notfound" | "notfound_slow")
                    );
                    cause.times = attrs["times"].as_i64();
                    cause.sources = attrs["sources"].as_i64();
                    cause.code = match (action.as_str(), attrs["class"].as_str()) {
                        ("ban_net", _) if portscan => "portscan_net",
                        _ if portscan => "portscan",
                        ("ban_net", _) => "net",
                        (_, Some("probe")) => "probe",
                        (_, Some("trap")) => "trap",
                        (_, Some("bad")) => "bad",
                        (_, Some("waf")) => "waf",
                        (_, Some("attack")) => "attack",
                        (_, Some("notfound")) => "notfound",
                        _ => "unknown",
                    };
                    Change::Ban(cause)
                };
                let mechanism = if portscan {
                    Mechanism::Portscan
                } else {
                    Mechanism::Webscan
                };
                (mechanism, net, change)
            } else {
                // IPv6 は 1 段目から /64 で登録する
                let (code, prefix) = match (attrs["rule"].as_str(), src.is_ipv4()) {
                    (Some("portscan_ban"), true) => ("portscan", 32),
                    (Some("portscan_ban"), false) => ("portscan", 64),
                    (Some("portscan_net"), true) => ("portscan_net", 24),
                    (Some("portscan_net"), false) => ("portscan_net", 64),
                    _ => continue,
                };
                cause.code = code;
                cause.port = row.try_get("dst_port")?;
                (Mechanism::Portscan, net_of(src, prefix), Change::Ban(cause))
            };
            changes
                .entry((host, mechanism, net))
                .or_default()
                .push((ts, change));
        }
        for order in orders.iter().filter(|o| o.action == "release" && o.took()) {
            release(&mut changes, order, &orders);
        }
        let manual = manual.into_iter().map(|(key, mut list)| {
            list.sort_by_key(|(ts, _)| *ts);
            (key, manual_timeline(list))
        });
        Ok(changes
            .into_iter()
            .map(|(key, list)| {
                let ttl = self.ttl(key.1);
                (key, timeline(list, ttl))
            })
            .chain(manual)
            .collect())
    }

    /// 期限の無い一覧 (scanblock と geoblock) が、期間の中で捨てた相手
    async fn listed_blocks(&self, from: i64, to: i64) -> Result<Vec<Item>> {
        // 送信のときは、宛先が一覧の相手
        let rows: Vec<ListedRow> = sqlx::query_as(
            "SELECT host, attrs ->> '$.rule' AS rule, \
                 COALESCE(attrs ->> '$.direction', 'in') AS direction, \
                 CASE WHEN attrs ->> '$.direction' = 'out' THEN dst_ip ELSE src_ip END AS addr, \
                 COUNT(*), MIN(ts), MAX(ts) FROM events \
                 WHERE kind = 'firewall' AND action = 'drop' AND ts >= ? AND ts < ? \
                 AND attrs ->> '$.rule' IN ('scanblock', 'geoblock') \
                 GROUP BY host, rule, direction, addr",
        )
        .bind(from)
        .bind(to)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .filter_map(|(host, rule, direction, addr, count, first, last)| {
                Some(Item {
                    host,
                    mechanism: Mechanism::parse(&rule)?,
                    net: addr?.parse::<IpAddr>().ok()?.into(),
                    at: last,
                    body: Body::Listed {
                        direction,
                        count,
                        first,
                    },
                })
            })
            .collect())
    }

    /// 遮断した理由。登録の記録に、その直前の要求、WAF のルール、ポートを足す
    async fn reason(
        &self,
        item: &Item,
        block: &Timed,
        all: &BTreeMap<Key, Vec<Timed>>,
    ) -> Result<BlockReason> {
        let cause = &block.cause;
        let mut reason = BlockReason {
            code: cause.code.to_owned(),
            text: reason_text(item, cause),
            hits: cause.hits,
            times: cause.times,
            sources: cause.sources,
            ..BlockReason::default()
        };
        // 復元の記録しか無いときの遮断の時刻は推定なので、直前の記録は探さない。手動の遮断の理由は
        // ログではなく、押した人のメモにある
        if block.estimated || item.mechanism == Mechanism::Manual {
            return Ok(reason);
        }
        let webscan = item.mechanism == Mechanism::Webscan;
        let single = item.scope() == BlockScope::Address;
        let before = match (webscan, cause.code) {
            (true, "net") => self.ttl(item.mechanism),
            (true, _) => cause.window.unwrap_or(10 * MINUTE), // webscan-ban が数える窓
            (false, "portscan_net") => HOUR,
            (false, _) => 2 * MINUTE,
        };
        let (from, to) = (block.blocked - before, block.blocked + AFTER);
        if webscan && !single {
            for ((host, mechanism, net), blocks) in all {
                let member = *host == item.host
                    && *mechanism == item.mechanism
                    && is_address(net)
                    && item.net.contains(net)
                    && blocks.iter().any(|b| (from..=to).contains(&b.blocked));
                if member {
                    reason.addresses.push(net.addr().to_string());
                }
            }
        }

        let mut qb = QueryBuilder::<Sqlite>::new(
            "SELECT kind, action, src_ip, dst_port, attrs FROM events WHERE kind IN ",
        );
        qb.push(if webscan {
            "('webscan', 'modsecurity')"
        } else {
            "('firewall')"
        })
        .push(" AND ts >= ")
        .push_bind(from)
        .push(" AND ts <= ")
        .push_bind(to)
        .push(" AND host IS ")
        .push_bind(item.host.clone());
        match item.net {
            IpNet::V4(net) if single => {
                qb.push(" AND src_ip = ").push_bind(net.addr().to_string());
            }
            // 「203.0.113.」で始まるもの ('/' は '.' の次の文字)
            IpNet::V4(net) => {
                let [a, b, c, _] = net.addr().octets();
                qb.push(" AND src_ip >= ")
                    .push_bind(format!("{a}.{b}.{c}."))
                    .push(" AND src_ip < ")
                    .push_bind(format!("{a}.{b}.{c}/"));
            }
            // 省いた書き方があるので、IPv6 は読んでから範囲に入るかを見る
            IpNet::V6(_) => {
                qb.push(" AND instr(src_ip, ':') > 0");
            }
        }
        qb.push(" ORDER BY ts DESC, id DESC LIMIT 1000");
        let rows = qb.build().fetch_all(&self.pool).await?;

        reason.ports.extend(cause.port);
        let mut detected = Vec::new();
        for row in &rows {
            let src: String = row.try_get("src_ip")?;
            if !src.parse::<IpAddr>().is_ok_and(|ip| item.net.contains(&ip)) {
                continue;
            }
            let kind: String = row.try_get("kind")?;
            let attrs: String = row.try_get("attrs")?;
            let attrs: Value = serde_json::from_str(&attrs).unwrap_or(Value::Null);
            let text = |name: &str| match &attrs[name] {
                Value::String(s) if !s.is_empty() => Some(clip(s)),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            match kind.as_str() {
                "webscan" => push_new(&mut reason.paths, text("path"), MAX_DETAILS),
                "modsecurity" => {
                    let hit = RuleHit {
                        rule_id: text("rule_id"),
                        msg: text("msg"),
                        uri: text("uri"),
                    };
                    let action: Option<String> = row.try_get("action")?;
                    if action.as_deref() == Some("block") {
                        push_new(&mut reason.rules, Some(hit), MAX_DETAILS);
                    } else {
                        push_new(&mut detected, Some(hit), MAX_DETAILS);
                    }
                }
                _ => {
                    push_new(&mut reason.ports, row.try_get("dst_port")?, MAX_PORTS);
                    if !single {
                        push_new(&mut reason.addresses, Some(src), MAX_DETAILS);
                    }
                }
            }
        }
        // 止めたルールを先に、検知だけのルールをあとに
        for hit in detected {
            push_new(&mut reason.rules, Some(hit), MAX_DETAILS);
        }
        reason.addresses.truncate(MAX_DETAILS);
        Ok(reason)
    }
}

/// 画面から自動遮断を外した記録を、その相手の記録に入れる。外しているあいだは、また登録されても
/// サーバーが少し後に外す。同じ相手を手動で遮断すると、そこで終わる
fn release(changes: &mut BTreeMap<Key, Vec<(i64, Change)>>, order: &OrderRow, all: &[OrderRow]) {
    let until = if order.state == "done" {
        let blocked = all.iter().find(|o| {
            let overlaps = o.net.contains(&order.net) || order.net.contains(&o.net);
            o.action == "block" && o.took() && o.host == order.host && o.ts > order.ts && overlaps
        });
        let end = order.ts + order.seconds * SECOND;
        blocked.map_or(end, |o| o.ts.min(end))
    } else {
        order.ts
    };
    for mechanism in Mechanism::AUTO {
        let key = (Some(order.host.clone()), mechanism, order.net);
        let Some(list) = changes.get_mut(&key) else {
            continue;
        };
        let lift = || Change::Release(order.person.clone());
        let again: Vec<i64> = list
            .iter()
            .filter(|(ts, change)| {
                (order.ts..until).contains(ts)
                    && matches!(change, Change::Ban(_) | Change::Restore(..))
            })
            .map(|(ts, _)| *ts)
            .collect();
        list.push((order.ts, lift()));
        list.extend(again.into_iter().map(|ts| (ts + RELEASED_AFTER, lift())));
        list.sort_by_key(|(ts, _)| *ts);
    }
}

/// 誰が、なぜ。画面から命じたものでなければ `None`
fn manual_detail(block: &Timed) -> Option<ManualDetail> {
    if block.by.is_none() && block.ended_by.is_none() {
        return None;
    }
    let split = |person: &Option<Person>| {
        let person = person.clone();
        person.map(|p| (p.name, p.note)).unzip()
    };
    let (by, note) = split(&block.by);
    let (ended_by, ended_note) = split(&block.ended_by);
    let problem = block.trouble.as_ref().map(|t| match t {
        Trouble::Failed(code) | Trouble::Unknown(code) => explain(code).to_owned(),
    });
    Some(ManualDetail {
        by,
        note: note.filter(|n| !n.is_empty()),
        ended_by,
        ended_note: ended_note.filter(|n| !n.is_empty()),
        problem,
    })
}

/// 理由から、ルールの番号、その説明、パスの組を取り出す。何も分からなければ、空の組を 1 つ返す
fn causes_of(reason: &BlockReason) -> Vec<(Option<String>, Option<String>, Option<String>)> {
    let path = |text: &str| text.split('?').next().unwrap_or_default().to_owned();
    let is_score = |rule: &RuleHit| {
        let id = rule.rule_id.as_deref();
        id.is_some_and(|id| SCORE_RULES.contains(&id))
    };
    let only_score = reason.rules.iter().all(is_score);
    let mut out: Vec<_> = reason
        .rules
        .iter()
        .filter(|rule| only_score || !is_score(rule))
        .map(|rule| {
            (
                rule.rule_id.clone(),
                rule.msg.clone(),
                rule.uri.as_deref().map(path),
            )
        })
        .collect();
    if out.is_empty() {
        out.extend(reason.paths.iter().map(|p| (None, None, Some(path(p)))));
    }
    if out.is_empty() {
        out.push((None, None, None));
    }
    out
}

/// まだ無ければ、`max` 個まで足す
fn push_new<T: PartialEq>(list: &mut Vec<T>, value: Option<T>, max: usize) {
    if let Some(value) = value {
        if list.len() < max && !list.contains(&value) {
            list.push(value);
        }
    }
}

fn reason_text(item: &Item, cause: &Cause) -> String {
    let span = match cause.window {
        Some(ms) if ms % HOUR == 0 => format!(" {} 時間に", ms / HOUR),
        Some(ms) if ms % MINUTE == 0 => format!(" {} 分に", ms / MINUTE),
        Some(ms) => format!(" {} 秒に", ms / SECOND),
        None => String::new(),
    };
    let times = match cause.hits {
        Some(n) if cause.distinct => format!("{span}違うパスで {n} 個"),
        Some(n) => format!("{span} {n} 回"),
        None => String::new(),
    };
    let prefix = item.net.prefix_len();
    let again = match cause.times {
        Some(n) if n > 1 => format!(" (続けて {n} 回目の遮断)"),
        _ => String::new(),
    };
    match cause.code {
        "probe" => format!("無いものを探す要求が{times}"),
        "trap" => format!("このサーバーに無い機器やアプリのパスへの要求が{times}"),
        "bad" => format!("壊れた要求が{times}"),
        "notfound" => format!("存在しないパス (404) への要求が{times}"),
        "waf" => format!("ModSecurity が止めた要求が{times}"),
        "attack" => format!("ModSecurity が重大な攻撃として止めた要求が{times}"),
        "net" => format!(
            "同じ /{prefix} の送信元を{}遮断したので、/{prefix} ごと遮断した",
            cause.sources.map_or(String::new(), |n| format!(" {n} 個"))
        ),
        "manual" => "管理者が画面から命じた遮断".into(),
        "portscan" => "短い時間に、閉じたポートをいくつも試した".into(),
        "portscan_net" => {
            format!("同じ /{prefix} から、時間をかけて閉じたポートをいくつも試した")
        }
        _ => "起動し直したときの復元の記録だけがあり、理由は分からない".into(),
    }
    .trim_end_matches('が')
    .to_owned()
        + &again
}

fn list_reason(mechanism: Mechanism) -> BlockReason {
    let (code, text) = match mechanism {
        Mechanism::Geoblock => ("geoblock", "遮断する国の範囲にある"),
        _ => ("scanblock", "過去に止めた相手一覧にある"),
    };
    BlockReason {
        code: code.into(),
        text: text.into(),
        ..BlockReason::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 24 * HOUR;

    fn ban(code: &'static str) -> Change {
        Change::Ban(Cause {
            code,
            ..Cause::default()
        })
    }

    fn net(text: &str) -> IpNet {
        text.parse().unwrap()
    }

    #[test]
    fn a_ban_ends_after_its_length() {
        let blocks = timeline([(1_000, ban("probe"))], DAY);
        assert_eq!(blocks.len(), 1);
        assert_eq!((blocks[0].blocked, blocks[0].expires), (1_000, 1_000 + DAY));
        assert!(!blocks[0].estimated);
        // 期限のあとの登録は別の 1 件
        let blocks = timeline([(0, ban("probe")), (DAY, ban("bad"))], DAY);
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].end, None);
    }

    #[test]
    fn a_restore_corrects_the_end_instead_of_adding_a_block() {
        // 3 日の設定のサーバー: 1 時間後に起動し直して、残りは 71 時間
        let blocks = timeline(
            [
                (0, ban("probe")),
                (HOUR, Change::Restore(71 * HOUR, None)),
                (2 * HOUR, Change::Restore(70 * HOUR, None)),
            ],
            DAY,
        );
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].expires, 72 * HOUR);
        assert_eq!(blocks[0].cause.code, "probe");
    }

    #[test]
    fn a_restore_without_a_ban_is_an_estimate() {
        let blocks = timeline([(DAY, Change::Restore(20 * HOUR, None))], DAY);
        assert_eq!(blocks.len(), 1);
        assert!(blocks[0].estimated);
        assert_eq!(blocks[0].blocked, 20 * HOUR);
        assert_eq!(blocks[0].expires, 44 * HOUR);
    }

    #[test]
    fn lifting_ends_a_block_until_it_is_restored() {
        let lifted = [(0, ban("attack")), (HOUR, Change::Lift)];
        assert_eq!(
            timeline(lifted.clone(), DAY)[0].end,
            Some(End::Lifted(HOUR))
        );
        // 起動し直すと戻る
        let back = timeline(
            lifted
                .into_iter()
                .chain([(2 * HOUR, Change::Restore(22 * HOUR, None))]),
            DAY,
        );
        assert_eq!((back.len(), back[0].end), (1, None));
        assert_eq!(back[0].expires, DAY);
        // 期限のあとの解除は、何も外していない
        let late = timeline([(0, ban("bad")), (DAY + 1, Change::Lift)], DAY);
        assert_eq!(late[0].end, None);
    }

    #[test]
    fn a_second_ban_within_the_block_means_the_first_was_gone() {
        let blocks = timeline(
            [
                (0, ban("portscan")),
                (500, ban("portscan")),
                (3 * HOUR, ban("portscan")),
            ],
            DAY,
        );
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].end, Some(End::Replaced(3 * HOUR)));
        assert_eq!(blocks[1].expires, 3 * HOUR + DAY);
    }

    #[test]
    fn reads_nft_commands_that_lift_a_block() {
        use Mechanism::*;
        let lift = |command: &str| parse_lift(command);
        assert_eq!(
            lift("/usr/sbin/nft delete element inet webscan ban4 { 203.0.113.5, 203.0.113.6 }"),
            [Lifted::Targets(
                Webscan,
                vec![net("203.0.113.5/32"), net("203.0.113.6/32")]
            )]
        );
        for command in [
            "nft delete element inet webscan ban4n { 203.0.113.0 }",
            "nft 'delete element inet my_webscan ban4n {203.0.113.0/24}'",
        ] {
            assert_eq!(
                lift(command),
                [Lifted::Targets(Webscan, vec![net("203.0.113.0/24")])],
                "{command}"
            );
        }
        assert_eq!(
            lift("/usr/sbin/nft delete element inet portscan ban6 { 2001:db8:1:2:: }"),
            [Lifted::Targets(Portscan, vec![net("2001:db8:1:2::/64")])]
        );
        assert_eq!(
            lift("nft flush set inet my_portscan ban4"),
            [Lifted::Set(Portscan, true, 32)]
        );
        for command in [
            "nft list set inet webscan ban4",
            "nft add element inet webscan ban4 { 203.0.113.5 }",
            "nft delete element inet webscan allow4 { 203.0.113.5 }",
            "nft delete element inet other ban4 { 203.0.113.5 }",
            "nft delete element",
            "/usr/bin/echo nft delete element inet webscan ban4 { 203.0.113.5 }",
            "/usr/local/sbin/hell-defense-manual list",
            "/usr/bin/echo hell-defense-manual clear",
            "hell-defense-manual unblock x",
            "",
        ] {
            assert_eq!(lift(command), [], "{command}");
        }
        let manual = "/usr/local/sbin/hell-defense-manual";
        assert_eq!(lift(&format!("{manual} clear")), [Lifted::AllManual]);
        assert_eq!(
            lift(&format!("{manual} unblock 203.0.113.5")),
            [Lifted::Targets(Manual, vec![net("203.0.113.5/32")])]
        );
        assert_eq!(
            lift(&format!("{manual} release 203.0.113.0/24")),
            [Webscan, Portscan].map(|m| Lifted::Targets(m, vec![net("203.0.113.0/24")]))
        );
    }

    #[test]
    fn an_address_finds_the_range_around_it() {
        let hit = |ip: &str, target: &str| IpMatch::parse(ip).unwrap().matches(&net(target));
        assert!(hit("203.0.113.5", "203.0.113.5/32"));
        assert!(hit("203.0.113.5", "203.0.113.0/24"));
        assert!(!hit("203.0.113.5", "203.0.113.50/32"));
        assert!(hit("203.0.113.0/24", "203.0.113.5/32"));
        assert!(hit("203.0.113.9/16", "203.0.113.0/24"));
        assert!(!hit("203.0.113.0/25", "203.0.113.200/32"));
        assert!(hit("2001:db8:1:2::99", "2001:db8:1:2::/64"));
        for partial in ["203.0.113", "203.0.113.*", " 203.0. "] {
            assert!(hit(partial, "203.0.113.5/32"), "{partial}");
        }
        assert!(hit("2001:DB8:1", "2001:db8:1:2::/64"));
        for bad in ["*", "example.com", "203.0.113.5/99", "1' OR '1", "%"] {
            assert!(IpMatch::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn checks_the_conditions() {
        let search = |args: BlockArgs| BlockSearch::new(args);
        let some = |text: &str| Some(text.to_owned());
        let default = search(BlockArgs::default()).unwrap();
        assert_eq!(default.mechanisms, Mechanism::AUTO);
        let all = BlockArgs {
            mechanism: some("all"),
            country: some("jp"),
            limit: Some(5_000),
            ..BlockArgs::default()
        };
        let all = search(all).unwrap();
        assert_eq!(all.mechanisms, Mechanism::ALL);
        assert_eq!(all.country.as_deref(), Some("JP"));
        assert_eq!(all.limit, 1000);
        for bad in [
            BlockArgs {
                mechanism: some("webscan,ufw"),
                ..BlockArgs::default()
            },
            BlockArgs {
                scope: some("/24"),
                ..BlockArgs::default()
            },
            BlockArgs {
                status: some("blocked"),
                ..BlockArgs::default()
            },
            BlockArgs {
                country: some("Japan"),
                ..BlockArgs::default()
            },
            BlockArgs {
                offset: Some(-1),
                ..BlockArgs::default()
            },
        ] {
            assert!(search(bad.clone()).is_err(), "{bad:?}");
        }
    }
}
