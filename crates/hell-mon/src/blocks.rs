//! 遮断されたアドレスの検索。どの範囲を、いつから、いつまで、なぜ遮断したかを 1 件ずつにまとめる。
//!
//! 遮断の表は持たず、問い合わせのたびに `events` から組み立てる。もとになるログは次のとおり。
//!
//! - webscan: `webscan-ban` の登録の記録 (`ban`、`net`、`restore`)
//! - portscan: nftables の `[nft portscan ban]` と `[nft portscan net]`
//! - scanblock / geoblock: 期限の無い一覧。登録の記録はログに無いので、実際に捨てた相手を出す
//! - 手での解除: sudo の `nft delete element` と `nft flush set`
//!
//! nftables の今の中身は見ていない。解除の予定は「登録の時刻 + 遮断の長さ」からの推定で、
//! webscan は起動し直したときの記録 (`restore` の残り秒数) があればそれに合わせる。再起動で消えた
//! portscan の登録や、sudo を通さない解除は、ログに残らないので分からない。

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::Result;
use hell_mon_core::redact;
use ipnet::IpNet;
use serde::Serialize;
use serde_json::Value;
use sqlx::{QueryBuilder, Row, Sqlite};
use utoipa::ToSchema;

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
    /// 既知のスキャナーの一覧
    Scanblock,
    /// 国ごとの割り当て範囲の一覧
    Geoblock,
}

impl Mechanism {
    pub const ALL: [Mechanism; 4] = [
        Mechanism::Webscan,
        Mechanism::Portscan,
        Mechanism::Scanblock,
        Mechanism::Geoblock,
    ];
    /// 振る舞いを見て自動で登録し、期限で外れるもの
    pub const AUTO: [Mechanism; 2] = [Mechanism::Webscan, Mechanism::Portscan];

    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "webscan" => Mechanism::Webscan,
            "portscan" => Mechanism::Portscan,
            "scanblock" => Mechanism::Scanblock,
            "geoblock" => Mechanism::Geoblock,
            _ => return None,
        })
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
}

impl BlockStatus {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "active" => BlockStatus::Active,
            "expired" => BlockStatus::Expired,
            "lifted" => BlockStatus::Lifted,
            "replaced" => BlockStatus::Replaced,
            "listed" => BlockStatus::Listed,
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
    /// `probe` `trap` `bad` `waf` `attack` (webscan の印)、`net` (同じ /24 から続いた)、
    /// `portscan` `portscan_net` `scanblock` `geoblock`、分からなければ `unknown`
    pub code: String,
    /// 日本語の説明
    pub text: String,
    /// 遮断までに数えた回数 (webscan)
    pub hits: Option<i64>,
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
    /// 解除の予定。一覧による遮断には期限が無いので null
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
    /// 仕組みごとの件数。`mechanism` 以外の条件で数えるので、選んでいない仕組みの件数も分かる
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
                            "mechanism は webscan、portscan、scanblock、geoblock (カンマ区切り) か、\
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
                None => invalid!("status は active、expired、lifted、replaced、listed"),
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
        })
    }
}

/// 登録、復元、解除の記録 1 つ
#[derive(Debug, Clone, PartialEq)]
enum Change {
    Ban(Cause),
    /// 起動し直して、残りの時間 (ミリ秒) で登録を戻した
    Restore(i64),
    Lift,
}

#[derive(Debug, Clone, Default, PartialEq)]
struct Cause {
    code: &'static str,
    hits: Option<i64>,
    sources: Option<i64>,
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
}

impl Timed {
    fn active_at(&self, ts: i64) -> bool {
        self.end.is_none() && self.blocked <= ts && ts < self.expires
    }
}

/// 同じサーバーの同じ相手の記録 (古い順) から、遮断を 1 件ずつに分ける。`ttl` は遮断の長さ
fn timeline(changes: impl IntoIterator<Item = (i64, Change)>, ttl: i64) -> Vec<Timed> {
    let mut out: Vec<Timed> = Vec::new();
    for (ts, change) in changes {
        let last = out.last_mut();
        match change {
            Change::Ban(cause) => {
                if let Some(last) = last.filter(|last| last.active_at(ts)) {
                    if ts - last.blocked < SAME_BAN {
                        continue;
                    }
                    // 遮断中の相手は捨てられるので、もう一度は登録されない。登録が途中で消えていた
                    last.end = Some(End::Replaced(ts));
                }
                out.push(Timed {
                    blocked: ts,
                    estimated: false,
                    expires: ts + ttl,
                    end: None,
                    cause,
                });
            }
            Change::Restore(remaining) => match last {
                // 手で外したあとでも、起動し直すと戻る
                Some(last) => {
                    last.expires = ts + remaining;
                    last.end = None;
                }
                None => out.push(Timed {
                    blocked: (ts + remaining - ttl).min(ts),
                    estimated: true,
                    expires: ts + remaining,
                    end: None,
                    cause: Cause {
                        code: "unknown",
                        ..Cause::default()
                    },
                }),
            },
            Change::Lift => {
                if let Some(last) = last.filter(|last| last.active_at(ts)) {
                    last.end = Some(End::Lifted(ts));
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
}

/// `nft delete element inet webscan ban4 { 203.0.113.5, 203.0.113.6 }` を読む。
/// 遮断の集合に触らないコマンドなら空
fn parse_lift(command: &str) -> Vec<Lifted> {
    let mut out = Vec::new();
    if !command_is_nft(command) {
        return out;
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
    Timed(Timed),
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
            Body::Timed(t) => match t.end {
                Some(End::Lifted(_)) => BlockStatus::Lifted,
                Some(End::Replaced(_)) => BlockStatus::Replaced,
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
                if (from..to).contains(&block.blocked) {
                    items.push(Item {
                        host: host.clone(),
                        mechanism: *mechanism,
                        net: *net,
                        at: block.blocked,
                        body: Body::Timed(block.clone()),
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
                Body::Timed(block) => Some(block),
                Body::Listed { .. } => None,
            };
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
                status: item.status(now),
                blocked_at: timed.map(|t| rfc3339_millis(t.blocked)),
                blocked_at_estimated: timed.is_some_and(|t| t.estimated),
                expires_at: timed.map(|t| rfc3339_millis(t.expires)),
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

    fn ttl(&self, mechanism: Mechanism) -> i64 {
        let hours = match mechanism {
            Mechanism::Portscan => self.block_hours.portscan,
            _ => self.block_hours.webscan,
        };
        i64::from(hours) * HOUR
    }

    /// 期限のある遮断 (webscan と portscan)。期間より前の登録や、あとの復元と解除も読む
    async fn timed_blocks(&self, from: i64, to: i64) -> Result<BTreeMap<Key, Vec<Timed>>> {
        let ttl = Mechanism::AUTO.map(|m| self.ttl(m)).into_iter().max();
        let ttl = ttl.unwrap_or_default();
        let (from, to) = (from - ttl, to.saturating_add(ttl));
        let mut qb = QueryBuilder::<Sqlite>::new("");
        for (i, condition) in [
            "kind = 'webscan_ban' AND action IN ('ban', 'ban_net', 'restore')",
            "kind = 'firewall' AND action = 'ban'",
            "kind = 'sudo' AND action = 'sudo' AND instr(attrs, 'nft') > 0",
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
            let (mechanism, net, change) = if kind == "webscan_ban" {
                let prefix = attrs["prefix"].as_u64().and_then(|p| u8::try_from(p).ok());
                let net = prefix.map_or_else(|| src.into(), |p| net_of(src, p));
                let change = if action == "restore" {
                    Change::Restore(attrs["remaining"].as_i64().unwrap_or(0) * SECOND)
                } else {
                    cause.hits = attrs["hits"].as_i64();
                    cause.sources = attrs["sources"].as_i64();
                    cause.code = match (action.as_str(), attrs["class"].as_str()) {
                        ("ban_net", _) => "net",
                        (_, Some("probe")) => "probe",
                        (_, Some("trap")) => "trap",
                        (_, Some("bad")) => "bad",
                        (_, Some("waf")) => "waf",
                        (_, Some("attack")) => "attack",
                        _ => "unknown",
                    };
                    Change::Ban(cause)
                };
                (Mechanism::Webscan, net, change)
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
        Ok(changes
            .into_iter()
            .map(|(key, list)| {
                let ttl = self.ttl(key.1);
                (key, timeline(list, ttl))
            })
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
            sources: cause.sources,
            ..BlockReason::default()
        };
        // 復元の記録しか無いときの遮断の時刻は推定なので、直前の記録は探さない
        if block.estimated {
            return Ok(reason);
        }
        let webscan = item.mechanism == Mechanism::Webscan;
        let single = item.scope() == BlockScope::Address;
        let before = match (webscan, cause.code) {
            (true, "net") => self.ttl(item.mechanism),
            (true, _) => 10 * MINUTE, // webscan-ban が数える窓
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
    let times = cause.hits.map_or(String::new(), |n| format!(" {n} 回"));
    let prefix = item.net.prefix_len();
    match cause.code {
        "probe" => format!("無いものを探す要求が{times}"),
        "trap" => format!("このサーバーに無い機器やアプリのパスへの要求が{times}"),
        "bad" => format!("壊れた要求が{times}"),
        "waf" => format!("ModSecurity が止めた要求が{times}"),
        "attack" => format!("ModSecurity が重大な攻撃として止めた要求が{times}"),
        "net" => format!(
            "同じ /{prefix} の送信元を{}遮断したので、/{prefix} ごと遮断した",
            cause.sources.map_or(String::new(), |n| format!(" {n} 個"))
        ),
        "portscan" => "短い時間に、閉じたポートをいくつも試した".into(),
        "portscan_net" => {
            format!("同じ /{prefix} から、時間をかけて閉じたポートをいくつも試した")
        }
        _ => "起動し直したときの復元の記録だけがあり、理由は分からない".into(),
    }
    .trim_end_matches('が')
    .to_owned()
}

fn list_reason(mechanism: Mechanism) -> BlockReason {
    let (code, text) = match mechanism {
        Mechanism::Geoblock => ("geoblock", "遮断する国の範囲にある"),
        _ => ("scanblock", "既知のスキャナーの一覧にある"),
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
                (HOUR, Change::Restore(71 * HOUR)),
                (2 * HOUR, Change::Restore(70 * HOUR)),
            ],
            DAY,
        );
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].expires, 72 * HOUR);
        assert_eq!(blocks[0].cause.code, "probe");
    }

    #[test]
    fn a_restore_without_a_ban_is_an_estimate() {
        let blocks = timeline([(DAY, Change::Restore(20 * HOUR))], DAY);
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
                .chain([(2 * HOUR, Change::Restore(22 * HOUR))]),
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
            "",
        ] {
            assert_eq!(lift(command), [], "{command}");
        }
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
