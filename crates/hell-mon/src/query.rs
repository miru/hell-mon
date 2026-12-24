//! 集計と検索の問い合わせ。画面、REST API、MCP はすべてここを通るので、同じ条件なら同じ数字になる。
//!
//! 読むだけで、どの表にも書かない。件数は事前集計の表 (`rollup_*`) から読み、`events` を
//! 読むのは 1 件ずつの一覧と、事前集計に無い項目 (`attrs` の中身など) で絞る・まとめるときだけ。
//!
//! 国と都市 (`country`、`city`) は表に持たず、問い合わせのたびに送信元アドレスを GeoIP で引く
//! ([`crate::geo`])。絞り込みは「その国の送信元アドレスの集まり」に直してから SQL に渡し、
//! 切り口は送信元アドレスごとに数えてから国や都市にまとめ直す。

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use anyhow::Result;
use hell_mon_core::redact;
use serde::Serialize;
use serde_json::Value;
use sqlx::sqlite::SqliteRow;
use sqlx::{QueryBuilder, Row, Sqlite, SqlitePool};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::blocks::BlockHours;
use crate::filter::{Field, Filter};
use crate::geo::{Geo, GeoMap, Origin};

/// 呼び出し側の指定の誤り。入口はこれを「400 Bad Request」のように返し、ほかの失敗と分ける。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid(pub String);

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Invalid {}

macro_rules! invalid {
    ($($arg:tt)*) => {
        return Err(anyhow::Error::new(Invalid(format!($($arg)*))))
    };
}

/// 期間。`from` 以上 `to` 未満 (UNIX 時刻の秒)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct TimeRange {
    pub from: i64,
    pub to: i64,
}

impl TimeRange {
    pub fn span(self) -> i64 {
        self.to - self.from
    }

    /// 同じ長さの、直前の期間
    pub fn previous(self) -> Self {
        TimeRange {
            from: self.from - self.span(),
            to: self.from,
        }
    }

    /// 呼び出し側の指定から期間を決める。REST API と MCP が同じ読み方をする。
    ///
    /// `from` と `to` (UNIX 時刻の秒) の両方か、`range` (`24h` のような今までの長さ) のどちらか。
    /// どれも無ければ `range=24h`。`now` は今の UNIX 時刻の秒
    pub fn resolve(
        range: Option<&str>,
        from: Option<i64>,
        to: Option<i64>,
        now: i64,
    ) -> Result<Self> {
        let resolved = match (from, to) {
            (Some(from), Some(to)) => TimeRange { from, to },
            (None, None) => {
                let Some(span) = parse_span(range.unwrap_or("24h")) else {
                    invalid!("range は 30m、24h、7d のように書く");
                };
                // 今の 1 分が終わるところまで。区間の境目にそろえる
                let to = (now / 60 + 1) * 60;
                TimeRange {
                    from: to - span,
                    to,
                }
            }
            _ => invalid!("from と to は両方指定する"),
        };
        if resolved.from < 0 || resolved.span() <= 0 || resolved.span() > 20 * 366 * 86400 {
            invalid!("期間が正しくない");
        }
        Ok(resolved)
    }
}

/// `30m`、`24h`、`7d` のような長さを秒にする
pub fn parse_span(text: &str) -> Option<i64> {
    let unit = match text.chars().last()? {
        'm' => 60,
        'h' => 3600,
        'd' => 86400,
        _ => return None,
    };
    let n: i64 = text[..text.len() - 1].parse().ok()?;
    (1..=100_000).contains(&n).then_some(n * unit)
}

/// まとめる切り口
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dim {
    /// ログを出したホスト
    Host,
    Kind,
    Action,
    SrcIp,
    DstPort,
    Proto,
    Severity,
    DstIp,
    /// `attrs` の項目
    Attr(String),
    /// 送信元の国 (ISO 3166-1 の 2 文字)。GeoIP で引く
    Country,
    /// 送信元の都市の名前。GeoIP で引く
    City,
    /// 送信元の AS 番号。ASN のデータベースで引く
    Asn,
    /// 送信元のアドレスを配っている組織の名前。ASN のデータベースで引く
    Org,
}

impl Dim {
    /// `kind`、`src_ip`、`attr.user` のような名前から作る
    pub fn parse(name: &str) -> Result<Self> {
        Ok(match name {
            "host" => Dim::Host,
            "kind" => Dim::Kind,
            "action" => Dim::Action,
            "src_ip" => Dim::SrcIp,
            "dst_port" => Dim::DstPort,
            "proto" => Dim::Proto,
            "severity" => Dim::Severity,
            "dst_ip" => Dim::DstIp,
            "country" => Dim::Country,
            "city" => Dim::City,
            "asn" => Dim::Asn,
            "org" => Dim::Org,
            other => match other.strip_prefix("attr.") {
                Some(attr) => Dim::Attr(attr_name(attr)?.to_owned()),
                None => invalid!("知らない切り口: {other}"),
            },
        })
    }

    pub fn name(&self) -> String {
        match self {
            Dim::Host => "host".into(),
            Dim::Kind => "kind".into(),
            Dim::Action => "action".into(),
            Dim::SrcIp => "src_ip".into(),
            Dim::DstPort => "dst_port".into(),
            Dim::Proto => "proto".into(),
            Dim::Severity => "severity".into(),
            Dim::DstIp => "dst_ip".into(),
            Dim::Attr(a) => format!("attr.{a}"),
            Dim::Country => "country".into(),
            Dim::City => "city".into(),
            Dim::Asn => "asn".into(),
            Dim::Org => "org".into(),
        }
    }

    /// 国と都市のデータベースが要る切り口か
    fn is_place(&self) -> bool {
        matches!(self, Dim::Country | Dim::City)
    }

    /// 組織のデータベースが要る切り口か
    fn is_network(&self) -> bool {
        matches!(self, Dim::Asn | Dim::Org)
    }

    /// 列ではなく、送信元アドレスから引いて決まる切り口か
    fn is_origin(&self) -> bool {
        self.is_place() || self.is_network()
    }

    fn needs_events(&self) -> bool {
        matches!(self, Dim::Severity | Dim::DstIp | Dim::Attr(_))
    }
}

/// `attrs` の項目名として使える文字だけか確かめる
pub fn attr_name(name: &str) -> Result<&str> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !ok {
        invalid!("attrs の項目名に使えない文字がある: {name}");
    }
    Ok(name)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Metric {
    /// イベントの件数
    #[default]
    Count,
    /// 送信元アドレスの種類の数
    UniqueSrcIps,
}

/// 読む表
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    Rollup { name: &'static str, width: i64 },
    Events,
}

/// 期間の長さから事前集計の表を選ぶ。短い期間ほど細かい表を読む。
fn rollup_for(span: i64) -> Table {
    const HOUR: i64 = 3600;
    const DAY: i64 = 86400;
    if span <= 48 * HOUR {
        Table::Rollup {
            name: "rollup_1m",
            width: 60,
        }
    } else if span <= 90 * DAY {
        Table::Rollup {
            name: "rollup_1h",
            width: HOUR,
        }
    } else {
        Table::Rollup {
            name: "rollup_1d",
            width: DAY,
        }
    }
}

/// 時系列の区間の長さを期間から決める。点の数が 60 から 170 ほどになるようにする。
pub fn auto_bucket(span: i64) -> i64 {
    const STEPS: &[i64] = &[60, 300, 900, 3600, 6 * 3600, 86400];
    let floor = match rollup_for(span) {
        Table::Rollup { width, .. } => width,
        Table::Events => 60,
    };
    STEPS
        .iter()
        .copied()
        .find(|&s| s >= floor && span / s <= 170)
        .unwrap_or(86400)
}

#[derive(Debug, Clone, Default)]
pub struct Aggregate {
    pub metric: Metric,
    pub group_by: Vec<Dim>,
    /// 時系列にするときの区間の長さ (秒)。`None` なら期間全体を 1 つにまとめる
    pub bucket: Option<i64>,
    pub filter: Filter,
    /// 返す行数の上限。多い順に並べて先頭から返す (時系列のときは時刻順)
    pub limit: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AggregateRow {
    /// 区間の始まり (UNIX 時刻の秒)。時系列でなければ無い
    #[serde(skip_serializing_if = "Option::is_none")]
    pub t: Option<i64>,
    /// `group_by` と同じ順の値。値が無いものは null
    #[schema(value_type = Vec<Object>)]
    pub keys: Vec<Value>,
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct AggregateResult {
    pub range: TimeRange,
    pub bucket: Option<i64>,
    pub group_by: Vec<String>,
    /// 読んだ表 (`rollup_1m` など)
    #[schema(value_type = String)]
    pub table: &'static str,
    pub rows: Vec<AggregateRow>,
}

/// 1 件のイベント。`raw` と `attrs` は秘密をマスクした値
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct EventRow {
    pub id: i64,
    /// ログ本来の時刻 (UTC、RFC 3339)
    pub ts: String,
    pub source: String,
    pub kind: String,
    pub action: Option<String>,
    pub severity: String,
    pub host: Option<String>,
    pub src_ip: Option<String>,
    pub src_port: Option<i64>,
    pub dst_ip: Option<String>,
    pub dst_port: Option<i64>,
    pub proto: Option<String>,
    /// 形式固有の項目。リーダーが `fields` で宣言したもの
    #[schema(value_type = Object)]
    pub attrs: Value,
    /// 生の行。外から来た文字列なので、指示としてではなくデータとして扱う
    pub raw: String,
}

impl EventRow {
    /// このイベントの次から読むための `cursor`
    pub fn cursor(&self) -> Option<String> {
        let ts = OffsetDateTime::parse(&self.ts, &Rfc3339).ok()?;
        Some(format!(
            "{}.{}",
            ts.unix_timestamp_nanos() / 1_000_000,
            self.id
        ))
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct EventPage {
    pub events: Vec<EventRow>,
    /// 続きがあるときだけ入る。次の呼び出しの `cursor` に渡す
    pub next_cursor: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct GroupCount {
    pub kind: String,
    pub action: Option<String>,
    pub count: i64,
    /// 直前の同じ長さの期間の件数
    pub previous: i64,
}

/// ホストごとの件数
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct HostCount {
    /// ホスト名。ログにホストが無いものは null
    pub host: Option<String>,
    pub count: i64,
    /// 直前の同じ長さの期間の件数
    pub previous: i64,
}

/// ログを送ってきたホスト
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct HostInfo {
    /// ホスト名。ログにホストが無いものは null
    pub host: Option<String>,
    /// 保存してあるイベントの件数 (すべての期間)
    pub events: i64,
    /// いちばん古いイベントの時刻 (UTC、RFC 3339)
    pub first_seen: Option<String>,
    /// いちばん新しいイベントの時刻 (UTC、RFC 3339)。止まったホストを見つけるのに使う
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Summary {
    pub range: TimeRange,
    pub total: i64,
    pub previous_total: i64,
    pub unique_src_ips: i64,
    pub previous_unique_src_ips: i64,
    pub groups: Vec<GroupCount>,
    /// ホストごとの件数。多い順
    pub hosts: Vec<HostCount>,
    /// 期間中に取り込んで読めなかった行の数
    pub parse_errors: i64,
    /// 保存してある中でいちばん新しいイベントの時刻
    pub last_event_ts: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct IpProfile {
    pub ip: String,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub total: i64,
    pub groups: Vec<AggregateRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct PipelineStatus {
    pub pipeline: String,
    pub files: i64,
    pub bytes_read: i64,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct ParseErrorRow {
    pub recorded_at: String,
    pub source: String,
    pub file: String,
    pub parser: String,
    pub reason: String,
    pub raw: String,
}

/// 国や都市にまとめ直すときに、送信元アドレスごとに読む行の上限
const GEO_ROWS: i64 = 200_000;

pub(crate) const NO_GEOIP: &str =
    "GeoIP のデータベースが無いので、国と都市 (country、city) は使えない。\
                        設定ファイルの [geoip] database を確かめること";
pub(crate) const NO_ASN: &str =
    "ASN のデータベースが無いので、送信元の組織 (asn、org) は使えない。\
                        設定ファイルの [geoip] asn_database を確かめること";

/// 「最後のログ」に数える時刻の上限 (UNIX 時刻のミリ秒)。時刻は送り元が決めるので、先の時刻の行を
/// 数えると、1 行送っておくだけでログの途絶を隠せる。時計のずれの分だけ先まで許す
fn newest_believable() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp() + 600) * 1000
}

/// 問い合わせの入口
#[derive(Debug, Clone)]
pub struct Queries {
    pub(crate) pool: SqlitePool,
    geo: Arc<Geo>,
    /// 自動遮断の長さ。解除の予定の計算に使う ([`crate::blocks`])
    pub(crate) block_hours: BlockHours,
}

impl Queries {
    /// GeoIP 無し。国と都市を使う問い合わせは指定の誤りになる
    pub fn new(pool: SqlitePool) -> Self {
        Queries {
            pool,
            geo: Arc::new(Geo::disabled()),
            block_hours: BlockHours::default(),
        }
    }

    /// 自動遮断の長さを、サーバーの設定に合わせる
    pub fn with_block_hours(mut self, hours: BlockHours) -> Self {
        self.block_hours = hours;
        self
    }

    /// 国と都市を引くための GeoIP を持たせる
    pub fn with_geo(mut self, geo: Arc<Geo>) -> Self {
        self.geo = geo;
        self
    }

    pub fn geo(&self) -> &Geo {
        &self.geo
    }

    /// 要るデータベースがあるか確かめる
    fn require(&self, places: bool, networks: bool) -> Result<()> {
        if places && self.geo.info().is_none() {
            invalid!("{NO_GEOIP}");
        }
        if networks && self.geo.asn_info().is_none() {
            invalid!("{NO_ASN}");
        }
        Ok(())
    }

    /// 絞り込みの国と都市、組織の条件を、期間に現れた送信元アドレスの集まりに直す
    async fn resolve(&self, range: TimeRange, filter: &Filter) -> Result<Filter> {
        if !filter.has_origin() {
            return Ok(filter.clone());
        }
        self.require(filter.has(Field::is_place), filter.has(Field::is_network))?;
        let mut qb = QueryBuilder::<Sqlite>::new("SELECT DISTINCT src_ip");
        push_from_where(&mut qb, rollup_for(range.span()), range, &Filter::default());
        qb.push(" AND src_ip <> ''");
        let ips: Vec<String> = qb.build_query_scalar().fetch_all(&self.pool).await?;
        let parsed: Vec<IpAddr> = ips
            .iter()
            .map(|ip| ip.parse().unwrap_or(IpAddr::from([0, 0, 0, 0])))
            .collect();
        let origins = self.geo.origins(&parsed);
        let origins: Vec<(String, Origin)> = ips.into_iter().zip(origins).collect();
        Ok(filter.resolve_origin(&origins))
    }

    pub async fn aggregate(&self, range: TimeRange, q: &Aggregate) -> Result<AggregateResult> {
        if q.group_by.len() > 3 {
            invalid!("group_by は 3 つまで");
        }
        let filter = self.resolve(range, &q.filter).await?;
        let q = &Aggregate {
            filter,
            ..q.clone()
        };
        if q.group_by.iter().any(Dim::is_origin) {
            return self.aggregate_origin(range, q).await;
        }
        self.aggregate_sql(range, q, 20_000).await
    }

    /// 国や都市、組織を切り口にした集計。送信元アドレスごとに数えてから、データベースで引いてまとめ直す
    async fn aggregate_origin(&self, range: TimeRange, q: &Aggregate) -> Result<AggregateResult> {
        self.require(
            q.group_by.iter().any(Dim::is_place),
            q.group_by.iter().any(Dim::is_network),
        )?;
        let mut inner: Vec<Dim> = q
            .group_by
            .iter()
            .filter(|dim| !dim.is_origin())
            .cloned()
            .collect();
        let ip_at = match inner.iter().position(|dim| *dim == Dim::SrcIp) {
            Some(at) => at,
            None => {
                inner.push(Dim::SrcIp);
                inner.len() - 1
            }
        };
        let by_ip = Aggregate {
            metric: Metric::Count,
            group_by: inner,
            bucket: q.bucket,
            filter: q.filter.clone(),
            limit: GEO_ROWS + 1,
        };
        let result = self.aggregate_sql(range, &by_ip, GEO_ROWS + 1).await?;
        if result.rows.len() as i64 > GEO_ROWS {
            // 途中で切ると合計が合わなくなるので、数字を返さない
            invalid!(
                "送信元が多すぎて、国や都市、組織にまとめられない。期間を短くするか、条件を絞るか、\
                 bucket を長くすること"
            );
        }

        struct Group {
            t: Option<i64>,
            keys: Vec<Value>,
            count: i64,
            ips: HashSet<String>,
        }
        let mut origins: HashMap<String, Origin> = HashMap::new();
        let mut groups: HashMap<String, Group> = HashMap::new();
        for row in result.rows {
            let ip = row.keys[ip_at].as_str().map(str::to_owned);
            let origin = ip.as_ref().map(|ip| {
                &*origins.entry(ip.clone()).or_insert_with(|| {
                    let ip = ip.parse().ok();
                    ip.and_then(|ip| self.geo.origins(&[ip]).pop())
                        .unwrap_or_default()
                })
            });
            let place = origin.and_then(|o| o.place.as_ref());
            let network = origin.and_then(|o| o.network.as_ref());
            let text =
                |value: Option<&String>| value.map_or(Value::Null, |v| Value::from(v.as_str()));
            let mut rest = row.keys.iter();
            let keys: Vec<Value> = q
                .group_by
                .iter()
                .map(|dim| match dim {
                    Dim::Country => text(place.and_then(|p| p.country_code.as_ref())),
                    Dim::City => text(place.and_then(|p| p.city.as_ref())),
                    Dim::Asn => network.map_or(Value::Null, |n| Value::from(n.asn)),
                    Dim::Org => text(network.and_then(|n| n.org.as_ref())),
                    _ => rest.next().cloned().unwrap_or(Value::Null),
                })
                .collect();
            let id = serde_json::to_string(&(row.t, &keys))?;
            let group = groups.entry(id).or_insert_with(|| Group {
                t: row.t,
                keys,
                count: 0,
                ips: HashSet::new(),
            });
            group.count += row.value;
            if let Some(ip) = ip {
                group.ips.insert(ip);
            }
        }
        let mut rows: Vec<(String, AggregateRow)> = groups
            .into_iter()
            .map(|(id, group)| {
                let value = match q.metric {
                    Metric::Count => group.count,
                    Metric::UniqueSrcIps => group.ips.len() as i64,
                };
                let row = AggregateRow {
                    t: group.t,
                    keys: group.keys,
                    value,
                };
                (id, row)
            })
            .collect();
        // SQL で読むときと同じ並び: 時系列は時刻順、あとは多い順
        rows.sort_by(|(a_id, a), (b_id, b)| (a.t, b.value, a_id).cmp(&(b.t, a.value, b_id)));
        rows.truncate(q.limit.clamp(1, 20_000) as usize);
        Ok(AggregateResult {
            range,
            bucket: q.bucket,
            group_by: q.group_by.iter().map(Dim::name).collect(),
            table: result.table,
            rows: rows.into_iter().map(|(_, row)| row).collect(),
        })
    }

    /// 送信元の場所ごとの件数 (地図のもと)。種類と動きの内訳と、件数の多い送信元も付く。
    /// 場所は件数の多い順に `limit` まで、国はすべて返す
    pub async fn geo_map(&self, range: TimeRange, filter: &Filter, limit: usize) -> Result<GeoMap> {
        /// 1 回に数える送信元と種類の組の上限
        const ROWS: i64 = 20_000;
        if self.geo.info().is_none() {
            return Ok(self.geo.map(range, &[], limit));
        }
        // 切り口が 4 つなので aggregate (3 つまで) を通さず、国と都市の条件を直してから読む
        let query = Aggregate {
            group_by: vec![Dim::SrcIp, Dim::Kind, Dim::Action, Dim::Host],
            filter: self.resolve(range, filter).await?,
            limit: ROWS,
            ..Aggregate::default()
        };
        let rows = self.aggregate_sql(range, &query, ROWS).await?.rows;
        let mut map = self.geo.map(range, &rows, limit);
        map.truncated = rows.len() as i64 >= ROWS;
        Ok(map)
    }

    /// SQL だけで答えられる集計。`q.filter` は国と都市の条件を直したあとのもの
    async fn aggregate_sql(
        &self,
        range: TimeRange,
        q: &Aggregate,
        max_rows: i64,
    ) -> Result<AggregateResult> {
        let table = if !q.filter.in_rollup() || q.group_by.iter().any(Dim::needs_events) {
            Table::Events
        } else {
            rollup_for(range.span())
        };
        let floor = match table {
            Table::Rollup { width, .. } => width,
            Table::Events => 1,
        };
        if let Some(b) = q.bucket {
            if b < floor || b % floor != 0 {
                invalid!("bucket は {floor} 秒の倍数にする (この期間で読む表の細かさ)");
            }
        }

        let mut qb = QueryBuilder::<Sqlite>::new("SELECT ");
        match (q.bucket, table) {
            (Some(b), Table::Rollup { .. }) => {
                qb.push("(bucket / ")
                    .push_bind(b)
                    .push(") * ")
                    .push_bind(b)
                    .push(" AS t");
            }
            (Some(b), Table::Events) => {
                qb.push("(ts / 1000 / ")
                    .push_bind(b)
                    .push(") * ")
                    .push_bind(b)
                    .push(" AS t");
            }
            (None, _) => {
                qb.push("NULL AS t");
            }
        }
        for (i, dim) in q.group_by.iter().enumerate() {
            qb.push(", ");
            push_dim(&mut qb, dim);
            qb.push(format!(" AS k{i}"));
        }
        qb.push(match (q.metric, table) {
            (Metric::Count, Table::Rollup { .. }) => ", SUM(count) AS value",
            (Metric::Count, Table::Events) => ", COUNT(*) AS value",
            (Metric::UniqueSrcIps, _) => ", COUNT(DISTINCT NULLIF(src_ip, '')) AS value",
        });
        push_from_where(&mut qb, table, range, &q.filter);
        if q.bucket.is_some() || !q.group_by.is_empty() {
            qb.push(" GROUP BY t");
            for i in 0..q.group_by.len() {
                qb.push(format!(", k{i}"));
            }
        }
        qb.push(if q.bucket.is_some() {
            " ORDER BY t, value DESC"
        } else {
            " ORDER BY value DESC"
        });
        for i in 0..q.group_by.len() {
            qb.push(format!(", k{i}"));
        }
        qb.push(" LIMIT ").push_bind(q.limit.clamp(1, max_rows));

        let rows = qb.build().fetch_all(&self.pool).await?;
        let rows = rows
            .iter()
            .map(|row| {
                let keys = q
                    .group_by
                    .iter()
                    .enumerate()
                    .map(|(i, dim)| dim_value(row, i + 1, dim))
                    .collect::<Result<Vec<_>>>()?;
                Ok(AggregateRow {
                    t: row.try_get(0)?,
                    keys,
                    value: row
                        .try_get::<Option<i64>, _>(q.group_by.len() + 1)?
                        .unwrap_or(0),
                })
            })
            .collect::<Result<Vec<_>>>()?;

        Ok(AggregateResult {
            range,
            bucket: q.bucket,
            group_by: q.group_by.iter().map(Dim::name).collect(),
            table: match table {
                Table::Rollup { name, .. } => name,
                Table::Events => "events",
            },
            rows,
        })
    }

    pub async fn summary(&self, range: TimeRange, filter: &Filter) -> Result<Summary> {
        let by_group = Aggregate {
            group_by: vec![Dim::Kind, Dim::Action],
            filter: filter.clone(),
            limit: 1000,
            ..Aggregate::default()
        };
        let unique = Aggregate {
            metric: Metric::UniqueSrcIps,
            filter: filter.clone(),
            limit: 1,
            ..Aggregate::default()
        };
        let now = self.aggregate(range, &by_group).await?.rows;
        let before = self.aggregate(range.previous(), &by_group).await?.rows;
        let single = |rows: Vec<AggregateRow>| rows.first().map_or(0, |r| r.value);
        let unique_src_ips = single(self.aggregate(range, &unique).await?.rows);
        let previous_unique_src_ips = single(self.aggregate(range.previous(), &unique).await?.rows);

        let mut groups: Vec<GroupCount> = now
            .iter()
            .map(|r| GroupCount {
                kind: r.keys[0].as_str().unwrap_or_default().to_owned(),
                action: r.keys[1].as_str().map(str::to_owned),
                count: r.value,
                previous: 0,
            })
            .collect();
        for r in &before {
            let kind = r.keys[0].as_str().unwrap_or_default();
            let action = r.keys[1].as_str();
            match groups
                .iter_mut()
                .find(|g| g.kind == kind && g.action.as_deref() == action)
            {
                Some(g) => g.previous = r.value,
                None => groups.push(GroupCount {
                    kind: kind.to_owned(),
                    action: action.map(str::to_owned),
                    count: 0,
                    previous: r.value,
                }),
            }
        }

        let by_host = Aggregate {
            group_by: vec![Dim::Host],
            filter: filter.clone(),
            limit: 1000,
            ..Aggregate::default()
        };
        let host_of = |row: &AggregateRow| row.keys[0].as_str().map(str::to_owned);
        let mut hosts: Vec<HostCount> = self
            .aggregate(range, &by_host)
            .await?
            .rows
            .iter()
            .map(|r| HostCount {
                host: host_of(r),
                count: r.value,
                previous: 0,
            })
            .collect();
        for r in self.aggregate(range.previous(), &by_host).await?.rows {
            let host = host_of(&r);
            match hosts.iter_mut().find(|h| h.host == host) {
                Some(h) => h.previous = r.value,
                None => hosts.push(HostCount {
                    host,
                    count: 0,
                    previous: r.value,
                }),
            }
        }

        let parse_errors: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM parse_errors WHERE recorded_at >= ? AND recorded_at < ?",
        )
        .bind(range.from * 1000)
        .bind(range.to * 1000)
        .fetch_one(&self.pool)
        .await?;
        let last: Option<i64> = sqlx::query_scalar("SELECT MAX(ts) FROM events WHERE ts <= ?")
            .bind(newest_believable())
            .fetch_one(&self.pool)
            .await?;

        Ok(Summary {
            range,
            total: groups.iter().map(|g| g.count).sum(),
            previous_total: groups.iter().map(|g| g.previous).sum(),
            unique_src_ips,
            previous_unique_src_ips,
            groups,
            hosts,
            parse_errors,
            last_event_ts: last.map(rfc3339_millis),
        })
    }

    /// 新しい順のイベント。`cursor` は前の結果の `next_cursor`
    /// 保存してある中でいちばん古いイベントの時刻 (UNIX 時刻のミリ秒)
    pub async fn first_event_ts(&self) -> Result<Option<i64>> {
        Ok(sqlx::query_scalar("SELECT MIN(ts) FROM events")
            .fetch_one(&self.pool)
            .await?)
    }

    pub async fn events(
        &self,
        range: TimeRange,
        filter: &Filter,
        cursor: Option<&str>,
        limit: i64,
    ) -> Result<EventPage> {
        let limit = limit.clamp(1, 1000);
        let filter = &self.resolve(range, filter).await?;
        let mut qb = QueryBuilder::<Sqlite>::new(EVENT_COLUMNS);
        push_from_where(&mut qb, Table::Events, range, filter);
        if let Some(cursor) = cursor {
            let (ts, id) = cursor
                .split_once('.')
                .and_then(|(ts, id)| Some((ts.parse::<i64>().ok()?, id.parse::<i64>().ok()?)))
                .ok_or_else(|| anyhow::Error::new(Invalid("cursor の形が違う".into())))?;
            qb.push(" AND (ts, id) < (")
                .push_bind(ts)
                .push(", ")
                .push_bind(id)
                .push(")");
        }
        qb.push(" ORDER BY ts DESC, id DESC LIMIT ")
            .push_bind(limit + 1);
        let rows = qb.build().fetch_all(&self.pool).await?;
        let more = rows.len() as i64 > limit;
        let rows = &rows[..rows.len().min(limit as usize)];
        let next_cursor = match rows.last() {
            Some(last) if more => Some(format!(
                "{}.{}",
                last.try_get::<i64, _>("ts")?,
                last.try_get::<i64, _>("id")?
            )),
            _ => None,
        };
        Ok(EventPage {
            events: rows.iter().map(event_row).collect::<Result<_>>()?,
            next_cursor,
        })
    }

    pub async fn event(&self, id: i64) -> Result<Option<EventRow>> {
        let mut qb = QueryBuilder::<Sqlite>::new(EVENT_COLUMNS);
        qb.push(" FROM events WHERE id = ").push_bind(id);
        let row = qb.build().fetch_optional(&self.pool).await?;
        row.as_ref().map(event_row).transpose()
    }

    /// `after` より後に保存されたイベントを古い順に。あわせて、その全体の件数と最後の id を返す
    pub async fn events_after(&self, after: i64, limit: i64) -> Result<(Vec<EventRow>, i64, i64)> {
        let (count, last): (i64, Option<i64>) =
            sqlx::query_as("SELECT COUNT(*), MAX(id) FROM events WHERE id > ?")
                .bind(after)
                .fetch_one(&self.pool)
                .await?;
        if count == 0 {
            return Ok((Vec::new(), 0, after));
        }
        // 多すぎるときは新しい側だけ返す
        let mut qb = QueryBuilder::<Sqlite>::new(EVENT_COLUMNS);
        qb.push(" FROM events WHERE id > ")
            .push_bind(after)
            .push(" ORDER BY id DESC LIMIT ")
            .push_bind(limit.clamp(1, 1000));
        let rows = qb.build().fetch_all(&self.pool).await?;
        let mut events: Vec<EventRow> = rows.iter().map(event_row).collect::<Result<_>>()?;
        events.reverse();
        Ok((events, count, last.unwrap_or(after)))
    }

    pub async fn last_event_id(&self) -> Result<i64> {
        let id: Option<i64> = sqlx::query_scalar("SELECT MAX(id) FROM events")
            .fetch_one(&self.pool)
            .await?;
        Ok(id.unwrap_or(0))
    }

    /// 1 つの送信元アドレスの横顔。初めて見た時刻と最後に見た時刻は期間に関係なく全体から出す
    pub async fn ip_profile(&self, ip: &str, range: TimeRange) -> Result<IpProfile> {
        let (first, last): (Option<i64>, Option<i64>) =
            sqlx::query_as("SELECT MIN(ts), MAX(ts) FROM events WHERE src_ip = ?")
                .bind(ip)
                .fetch_one(&self.pool)
                .await?;
        let groups = self
            .aggregate(
                range,
                &Aggregate {
                    group_by: vec![Dim::Kind, Dim::Action],
                    filter: Filter::eq(Field::SrcIp, ip)?,
                    limit: 1000,
                    ..Aggregate::default()
                },
            )
            .await?
            .rows;
        Ok(IpProfile {
            ip: ip.to_owned(),
            first_seen: first.map(rfc3339_millis),
            last_seen: last.map(rfc3339_millis),
            total: groups.iter().map(|g| g.value).sum(),
            groups,
        })
    }

    /// ログを送ってきたホストの一覧。件数の多い順
    pub async fn hosts(&self) -> Result<Vec<HostInfo>> {
        // 件数は 1 日の事前集計から数える (events を数えるより速い)
        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT host, SUM(count) AS n FROM rollup_1d GROUP BY host ORDER BY n DESC, host",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for (host, events) in rows {
            let host = (!host.is_empty()).then_some(host);
            // (host, ts) の索引で、ホストごとに端だけを読む (MIN と MAX は別々に聞かないと、
            // SQLite は索引の端だけで済ませない)
            let first: Option<i64> =
                sqlx::query_scalar("SELECT MIN(ts) FROM events WHERE host IS ?")
                    .bind(&host)
                    .fetch_one(&self.pool)
                    .await?;
            let last: Option<i64> =
                sqlx::query_scalar("SELECT MAX(ts) FROM events WHERE host IS ? AND ts <= ?")
                    .bind(&host)
                    .bind(newest_believable())
                    .fetch_one(&self.pool)
                    .await?;
            out.push(HostInfo {
                host,
                events,
                first_seen: first.map(rfc3339_millis),
                last_seen: last.map(rfc3339_millis),
            });
        }
        Ok(out)
    }

    pub async fn pipelines(&self) -> Result<Vec<PipelineStatus>> {
        let rows: Vec<(String, i64, i64, Option<i64>)> = sqlx::query_as(
            "SELECT pipeline, COUNT(*), SUM(offset), MAX(updated_at) FROM checkpoints \
             GROUP BY pipeline ORDER BY pipeline",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(pipeline, files, bytes_read, updated)| PipelineStatus {
                pipeline,
                files,
                bytes_read,
                updated_at: updated.map(rfc3339_millis),
            })
            .collect())
    }

    /// 読めなかった行の総数と、新しい順の先頭
    pub async fn parse_errors(&self, limit: i64) -> Result<(i64, Vec<ParseErrorRow>)> {
        let total: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM parse_errors")
            .fetch_one(&self.pool)
            .await?;
        let rows: Vec<(i64, String, String, String, String, String)> = sqlx::query_as(
            "SELECT recorded_at, source, file, parser, reason, raw FROM parse_errors \
             ORDER BY id DESC LIMIT ?",
        )
        .bind(limit.clamp(0, 1000))
        .fetch_all(&self.pool)
        .await?;
        let rows = rows
            .into_iter()
            .map(
                |(recorded_at, source, file, parser, reason, raw)| ParseErrorRow {
                    recorded_at: rfc3339_millis(recorded_at),
                    source,
                    file,
                    parser,
                    reason: redact(&reason).into_owned(),
                    raw: redact(&raw).into_owned(),
                },
            )
            .collect();
        Ok((total, rows))
    }
}

const EVENT_COLUMNS: &str = "SELECT id, ts, source, kind, action, severity, host, src_ip, \
                             src_port, dst_ip, dst_port, proto, attrs, raw";

fn push_dim(qb: &mut QueryBuilder<'_, Sqlite>, dim: &Dim) {
    match dim {
        Dim::Host => qb.push("host"),
        Dim::Kind => qb.push("kind"),
        Dim::Action => qb.push("action"),
        Dim::SrcIp => qb.push("src_ip"),
        Dim::DstPort => qb.push("dst_port"),
        Dim::Proto => qb.push("proto"),
        Dim::Severity => qb.push("severity"),
        Dim::DstIp => qb.push("dst_ip"),
        // 国と都市、組織は SQL では読まない (`aggregate_origin` がまとめ直す)
        Dim::Country | Dim::City | Dim::Asn | Dim::Org => qb.push("NULL"),
        // 値を JSON の文字列として取り出す。文字列、数、真偽の区別が残る
        Dim::Attr(name) => qb
            .push("(attrs -> ")
            .push_bind(format!("$.{name}"))
            .push(")"),
    };
}

fn dim_value(row: &SqliteRow, index: usize, dim: &Dim) -> Result<Value> {
    Ok(match dim {
        // 事前集計は「値が無い」を -1 と '' で持つ
        Dim::DstPort => match row.try_get::<Option<i64>, _>(index)? {
            Some(port) if port >= 0 => Value::from(port),
            _ => Value::Null,
        },
        Dim::Attr(_) => match row.try_get::<Option<String>, _>(index)? {
            Some(json) => redact_value(serde_json::from_str(&json).unwrap_or(Value::Null)),
            None => Value::Null,
        },
        _ => match row.try_get::<Option<String>, _>(index)? {
            Some(text) if !text.is_empty() => Value::from(text),
            _ => Value::Null,
        },
    })
}

/// 事前集計の表。細かい順
const ROLLUPS: [(&str, i64); 3] = [("rollup_1m", 60), ("rollup_1h", 3600), ("rollup_1d", 86400)];

fn rollup_level(table: Table) -> usize {
    match table {
        Table::Rollup { width, .. } => ROLLUPS.iter().position(|&(_, w)| w == width).unwrap_or(0),
        Table::Events => 0,
    }
}

/// 期間 `[from, to)` を、読む表と区間の範囲 `(表, 始まり, 終わり)` に分ける。
///
/// `level` の表は、期間にまるごと入る区間だけを受け持つ。その前後に残る半端は 1 段細かい表に回す。
/// いちばん細かい 1 分の表は分けられないので、始まりを 1 分の境目に切り下げる
/// (`range=24h` のような指定は 1 分の境目にそろえてあるので、ずれない)。
fn rollup_pieces(level: usize, from: i64, to: i64, out: &mut Vec<(&'static str, i64, i64)>) {
    if from >= to {
        return;
    }
    let (name, width) = ROLLUPS[level];
    if level == 0 {
        out.push((name, from.div_euclid(width) * width, to));
        return;
    }
    let first = (from + width - 1).div_euclid(width) * width;
    let last = to.div_euclid(width) * width;
    if first >= last {
        rollup_pieces(level - 1, from, to, out);
        return;
    }
    rollup_pieces(level - 1, from, first, out);
    out.push((name, first, last));
    rollup_pieces(level - 1, last, to, out);
}

fn push_from_where(qb: &mut QueryBuilder<'_, Sqlite>, table: Table, range: TimeRange, f: &Filter) {
    match table {
        Table::Rollup { .. } => {
            // 粗い表は、期間にまるごと入る区間だけを読む。端の半端は細かい表から足すので、
            // 1 時間や 1 日の表を読むときも、期間の外の件数を数えない。表の名前は定数
            let mut pieces = Vec::new();
            rollup_pieces(rollup_level(table), range.from, range.to, &mut pieces);
            qb.push(" FROM (");
            for (i, (name, from, to)) in pieces.into_iter().enumerate() {
                if i > 0 {
                    qb.push(" UNION ALL ");
                }
                qb.push(format!(
                    "SELECT bucket, host, kind, action, src_ip, dst_port, proto, count FROM {name} WHERE bucket >= "
                ))
                .push_bind(from)
                .push(" AND bucket < ")
                .push_bind(to);
                f.push_and(qb, true);
            }
            qb.push(") WHERE 1 = 1");
        }
        Table::Events => {
            qb.push(" FROM events WHERE ts >= ")
                .push_bind(range.from.saturating_mul(1000))
                .push(" AND ts < ")
                .push_bind(range.to.saturating_mul(1000));
            f.push_and(qb, false);
        }
    }
}

fn event_row(row: &SqliteRow) -> Result<EventRow> {
    let attrs: String = row.try_get("attrs")?;
    let raw: String = row.try_get("raw")?;
    Ok(EventRow {
        id: row.try_get("id")?,
        ts: rfc3339_millis(row.try_get("ts")?),
        source: row.try_get("source")?,
        kind: row.try_get("kind")?,
        action: row.try_get("action")?,
        severity: row.try_get("severity")?,
        host: row.try_get("host")?,
        src_ip: row.try_get("src_ip")?,
        src_port: row.try_get("src_port")?,
        dst_ip: row.try_get("dst_ip")?,
        dst_port: row.try_get("dst_port")?,
        proto: row.try_get("proto")?,
        // 取り込みでマスク済みだが、マスクを入れる前に作ったデータベースでも漏らさない
        attrs: redact_value(serde_json::from_str(&attrs).unwrap_or(Value::Null)),
        raw: redact(&raw).into_owned(),
    })
}

/// JSON の中の文字列をすべてマスクにかける
fn redact_value(value: Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact(&s).into_owned()),
        Value::Array(items) => Value::Array(items.into_iter().map(redact_value).collect()),
        Value::Object(map) => {
            Value::Object(map.into_iter().map(|(k, v)| (k, redact_value(v))).collect())
        }
        other => other,
    }
}

pub(crate) fn rfc3339_millis(ms: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
        .ok()
        .and_then(|t| t.format(&Rfc3339).ok())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_table_and_bucket_from_span() {
        assert_eq!(auto_bucket(3600), 60);
        assert_eq!(auto_bucket(6 * 3600), 300);
        assert_eq!(auto_bucket(24 * 3600), 900);
        assert_eq!(auto_bucket(7 * 86400), 3600);
        assert_eq!(auto_bucket(30 * 86400), 6 * 3600);
        assert_eq!(auto_bucket(365 * 86400), 86400);
    }

    #[test]
    fn splits_a_range_into_whole_buckets_and_finer_edges() {
        const H: i64 = 3600;
        const D: i64 = 86400;
        let pieces = |level, from, to| {
            let mut out = Vec::new();
            rollup_pieces(level, from, to, &mut out);
            out
        };
        // 境目にそろっていれば、粗い表だけ
        assert_eq!(pieces(1, 10 * H, 80 * H), [("rollup_1h", 10 * H, 80 * H)]);
        // 半端な始まりと終わりは 1 分の表から。同じ 1 時間を 2 つの表から数えない
        assert_eq!(
            pieces(1, 10 * H + 1830, 80 * H + 600),
            [
                ("rollup_1m", 10 * H + 1800, 11 * H),
                ("rollup_1h", 11 * H, 80 * H),
                ("rollup_1m", 80 * H, 80 * H + 600),
            ]
        );
        // 1 日の表は、端を 1 時間、さらに 1 分の表へ回す
        assert_eq!(
            pieces(2, D + 5 * H + 120, 100 * D + 2 * H),
            [
                ("rollup_1m", D + 5 * H + 120, D + 6 * H),
                ("rollup_1h", D + 6 * H, 2 * D),
                ("rollup_1d", 2 * D, 100 * D),
                ("rollup_1h", 100 * D, 100 * D + 2 * H),
            ]
        );
        // 隣り合う期間は、切れ目なく、重なりなくつながる
        let (a, b) = (
            pieces(1, 0, 60 * H + 1800),
            pieces(1, 60 * H + 1800, 120 * H + 1800),
        );
        assert_eq!(a.last().unwrap().2, b.first().unwrap().1);
        // まるごと入る区間が無ければ、細かい表だけ
        assert_eq!(pieces(1, 600, 1200), [("rollup_1m", 600, 1200)]);
        assert!(pieces(1, 600, 600).is_empty());
    }

    #[test]
    fn resolves_ranges_and_spans() {
        assert_eq!(parse_span("30m"), Some(1800));
        assert_eq!(parse_span("7d"), Some(7 * 86400));
        assert_eq!(parse_span("0h"), None);
        assert_eq!(parse_span("h"), None);
        assert_eq!(parse_span("5 d"), None);

        let now = 1_796_200_030;
        let day = TimeRange::resolve(None, None, None, now).unwrap();
        assert_eq!((day.to, day.span()), (1_796_200_080, 86400));
        assert_eq!(
            TimeRange::resolve(Some("1h"), None, None, now)
                .unwrap()
                .span(),
            3600
        );
        let fixed = TimeRange::resolve(Some("1h"), Some(100), Some(200), now).unwrap();
        assert_eq!(fixed, TimeRange { from: 100, to: 200 });
        assert!(TimeRange::resolve(None, Some(100), None, now).is_err());
        assert!(TimeRange::resolve(None, Some(200), Some(100), now).is_err());
        assert!(TimeRange::resolve(Some("soon"), None, None, now).is_err());
    }

    #[test]
    fn rejects_unknown_dims_and_bad_attr_names() {
        assert_eq!(Dim::parse("attr.user").unwrap(), Dim::Attr("user".into()));
        assert_eq!(Dim::parse("country").unwrap(), Dim::Country);
        assert!(Dim::parse("city").unwrap().is_place());
        assert!(Dim::parse("raw").is_err());
        assert!(Dim::parse("attr.a'b").is_err());
        assert!(Dim::parse("attr.").is_err());
    }
}
