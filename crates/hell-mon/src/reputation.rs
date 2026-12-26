//! 送信元アドレスの評判を VirusTotal で引く。
//!
//! 評判は赤・黄・緑の 3 段にまとめて返す。引いた結果は SQLite に覚えておき、同じアドレスを
//! 何度も問い合わせない。無料の API キーは 1 分に 4 回、1 日に 500 回までなので、
//! 問い合わせるのは次のときだけ:
//!
//! - 送信元のページを開いたとき、MCP の `lookup_ip` で調べたとき (そのアドレスを 1 回)
//! - `serve` が動いている間、この 24 時間で件数の多い送信元を少しずつ (`auto_top`)
//!
//! 一覧 (多い送信元、イベントなど) は覚えている結果だけを出し、問い合わせない。
//!
//! 外に送るのはアドレスだけで、ログの中身は送らない。内側のアドレスや予約済みのアドレスは
//! 送らない。API キーはログにもエラーにも出さない。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sqlx::{AssertSqlSafe, SqlitePool};
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::filter::Filter;
use crate::query::{rfc3339_millis, Aggregate, Dim, Queries, TimeRange};

/// VirusTotal の API の置き場
const API_BASE: &str = "https://www.virustotal.com/api/v3";
/// 人が読むページ。API キーが無くても開ける
const GUI_BASE: &str = "https://www.virustotal.com/gui/ip-address";
/// API キーを渡す環境変数。設定ファイルの `api_key` より優先する
pub const API_KEY_ENV: &str = "HELL_MON_VIRUSTOTAL_API_KEY";
/// 悪性と判定したエンジンがこの数以上なら赤
const RED_MALICIOUS: i64 = 3;
/// 自動の問い合わせが 1 日の枠のうち使わずに残す割合の分母 (10 なら 1 割を、人が開いたとき用に残す)
const RESERVE_DIVISOR: i64 = 10;
/// 自動の問い合わせの間隔。1 分に 3 回までにして、1 回を人が開いたとき用に残す
const AUTO_INTERVAL: Duration = Duration::from_secs(20);

/// 表示にもログにも出さない文字列 (API キー)
#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Secret(value.into())
    }

    fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// 評判の 3 段
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// 危険: 悪性と判定したエンジンが 3 つ以上
    Red,
    /// 注意: 悪性か疑わしいと判定したエンジンが 1 つ以上
    Yellow,
    /// 問題なし: 悪性とも疑わしいとも判定されていない
    Green,
}

impl Level {
    fn as_str(self) -> &'static str {
        match self {
            Level::Red => "red",
            Level::Yellow => "yellow",
            Level::Green => "green",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "red" => Some(Level::Red),
            "yellow" => Some(Level::Yellow),
            "green" => Some(Level::Green),
            _ => None,
        }
    }

    fn from_stats(malicious: i64, suspicious: i64) -> Self {
        if malicious >= RED_MALICIOUS {
            Level::Red
        } else if malicious > 0 || suspicious > 0 {
            Level::Yellow
        } else {
            Level::Green
        }
    }
}

/// 1 つのアドレスの評判
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct IpReputation {
    /// `red` (危険)、`yellow` (注意)、`green` (問題なし)。まだ引いていない、
    /// VirusTotal に記録が無い、API キーが無いときは null
    pub level: Option<Level>,
    /// `checked` (引いた)、`pending` (まだ引いていない)、`disabled` (API キーが無いので引かない)
    #[schema(value_type = String)]
    pub status: &'static str,
    /// VirusTotal のこのアドレスのページ
    pub link: String,
    /// VirusTotal に問い合わせた時刻
    pub checked_at: Option<String>,
}

/// 問い合わせの決まり (設定ファイルの `[virustotal]`)
#[derive(Debug, Clone)]
pub struct Settings {
    pub api_key: Option<Secret>,
    /// 覚えた結果をこの日数だけ使い、過ぎたら引き直す
    pub cache_days: i64,
    pub requests_per_minute: i64,
    pub requests_per_day: i64,
    /// この 24 時間で件数の多い送信元を、いくつまで自動で引くか。0 なら自動では引かない
    pub auto_top: i64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            api_key: None,
            cache_days: 7,
            requests_per_minute: 4,
            requests_per_day: 500,
            auto_top: 50,
        }
    }
}

/// 応答の大きさ (バイト) の上限。ふつうは数十 KB
const MAX_REPORT: usize = 4 * 1024 * 1024;

struct Cached {
    level: Option<Level>,
    checked_at: i64,
}

pub struct Reputation {
    pool: SqlitePool,
    settings: Settings,
    client: reqwest::Client,
    api_base: String,
    /// 試験のときだけ、文書用のアドレス (203.0.113.0/24 など) も引く
    allow_reserved: bool,
    /// 問い合わせは 1 つずつ
    gate: tokio::sync::Mutex<()>,
    /// VirusTotal に断られたあと、この時刻までは問い合わせない
    blocked_until: Mutex<Option<Instant>>,
}

impl std::fmt::Debug for Reputation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Reputation")
            .field("enabled", &self.enabled())
            .finish()
    }
}

impl Reputation {
    pub fn new(pool: SqlitePool, settings: Settings) -> Self {
        Self::with_api_base(pool, settings, API_BASE)
    }

    /// 問い合わせ先を変える (試験用)。文書用のアドレスも引くようになる
    pub fn for_test(pool: SqlitePool, settings: Settings, api_base: &str) -> Self {
        let mut rep = Self::with_api_base(pool, settings, api_base);
        rep.allow_reserved = true;
        rep
    }

    /// 問い合わせ先だけを変える (試験用)。内側のアドレスを引かない決まりはそのまま
    #[doc(hidden)]
    pub fn set_api_base(&mut self, api_base: &str) {
        self.api_base = api_base.trim_end_matches('/').to_owned();
    }

    fn with_api_base(pool: SqlitePool, settings: Settings, api_base: &str) -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            // 転送に付いていくと、API キーのヘッダーを別の相手に渡すことがある
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("hell-mon/", env!("CARGO_PKG_VERSION")))
            .build()
            .expect("HTTP クライアントを作れる");
        Reputation {
            pool,
            settings,
            client,
            api_base: api_base.trim_end_matches('/').to_owned(),
            allow_reserved: false,
            gate: tokio::sync::Mutex::new(()),
            blocked_until: Mutex::new(None),
        }
    }

    /// API キーがあり、問い合わせられるか
    pub fn enabled(&self) -> bool {
        self.settings.api_key.is_some()
    }

    /// VirusTotal に聞いてよいアドレスか (外のアドレスだけ)
    fn eligible(&self, ip: IpAddr) -> bool {
        self.allow_reserved || is_public(ip)
    }

    /// VirusTotal のページ。内側のアドレスには無い
    pub fn link(&self, ip: IpAddr) -> Option<String> {
        self.eligible(ip).then(|| format!("{GUI_BASE}/{ip}"))
    }

    fn describe(&self, ip: IpAddr, cached: Option<&Cached>) -> Option<IpReputation> {
        let link = self.link(ip)?;
        Some(match cached {
            Some(c) => IpReputation {
                level: c.level,
                status: "checked",
                link,
                checked_at: Some(rfc3339_millis(c.checked_at)),
            },
            None => IpReputation {
                level: None,
                status: if self.enabled() {
                    "pending"
                } else {
                    "disabled"
                },
                link,
                checked_at: None,
            },
        })
    }

    async fn load(&self, ips: &[IpAddr]) -> Result<HashMap<IpAddr, Cached>> {
        let mut found = HashMap::new();
        for chunk in ips.chunks(200) {
            // 文字列に埋めるのは `?` の並びだけ。アドレスは束縛する
            let marks = vec!["?"; chunk.len()].join(",");
            let sql =
                format!("SELECT ip, level, checked_at FROM ip_reputation WHERE ip IN ({marks})");
            let mut query = sqlx::query_as::<_, (String, Option<String>, i64)>(AssertSqlSafe(sql));
            for ip in chunk {
                query = query.bind(ip.to_string());
            }
            for (ip, level, checked_at) in query.fetch_all(&self.pool).await? {
                if let Ok(ip) = ip.parse() {
                    let level = level.as_deref().and_then(Level::parse);
                    found.insert(ip, Cached { level, checked_at });
                }
            }
        }
        Ok(found)
    }

    /// 覚えている評判をまとめて返す (問い合わせない)。結果は渡した順で、内側のアドレスは `None`
    pub async fn cached_many(&self, ips: &[IpAddr]) -> Result<Vec<Option<IpReputation>>> {
        let eligible: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|&ip| self.eligible(ip))
            .collect();
        let found = self.load(&eligible).await?;
        Ok(ips
            .iter()
            .map(|&ip| self.describe(ip, found.get(&ip)))
            .collect())
    }

    /// 覚えている評判の段だけを返す (問い合わせない)。引いていないアドレスは入らない
    pub async fn cached_levels(&self, ips: &[IpAddr]) -> HashMap<IpAddr, Level> {
        let eligible: Vec<IpAddr> = ips
            .iter()
            .copied()
            .filter(|&ip| self.eligible(ip))
            .collect();
        match self.load(&eligible).await {
            Ok(found) => found
                .into_iter()
                .filter_map(|(ip, c)| Some((ip, c.level?)))
                .collect(),
            Err(e) => {
                tracing::warn!("評判を読めない: {e:#}");
                HashMap::new()
            }
        }
    }

    fn fresh(&self, cached: &Cached) -> bool {
        now_millis() - cached.checked_at < self.settings.cache_days * 86_400_000
    }

    /// 1 つのアドレスの評判。覚えていないか古ければ VirusTotal に問い合わせる。
    /// 回数の枠が無い、つながらないなどで引けなければ、覚えている結果 (無ければ `pending`) を返す
    pub async fn get(&self, ip: IpAddr) -> Result<Option<IpReputation>> {
        if !self.eligible(ip) {
            return Ok(None);
        }
        let cached = self.load(&[ip]).await?.remove(&ip);
        if !self.enabled() || cached.as_ref().is_some_and(|c| self.fresh(c)) {
            return Ok(self.describe(ip, cached.as_ref()));
        }
        let fetched = match self.fetch(ip, self.settings.requests_per_day).await {
            Ok(fetched) => fetched,
            Err(e) => {
                tracing::warn!("VirusTotal で {ip} を引けない: {e:#}");
                None
            }
        };
        Ok(self.describe(ip, fetched.as_ref().or(cached.as_ref())))
    }

    /// VirusTotal に問い合わせて覚える。回数の枠が無ければ `None`
    async fn fetch(&self, ip: IpAddr, day_limit: i64) -> Result<Option<Cached>> {
        let Some(key) = &self.settings.api_key else {
            return Ok(None);
        };
        let _gate = self.gate.lock().await;
        // 待っている間に、ほかの呼び出しが引き終えているかもしれない
        if let Some(cached) = self.load(&[ip]).await?.remove(&ip) {
            if self.fresh(&cached) {
                return Ok(Some(cached));
            }
        }
        if self.blocked() || !self.reserve(day_limit).await? {
            return Ok(None);
        }
        let mut response = self
            .client
            .get(format!("{}/ip_addresses/{ip}", self.api_base))
            .header("x-apikey", key.expose())
            .header("accept", "application/json")
            .send()
            .await
            // 失敗の文に URL 以外は入らない (ヘッダーの API キーは出ない)
            .map_err(|e| anyhow::anyhow!("つながらない: {}", e.without_url()))?;
        let status = response.status().as_u16();
        let level = match status {
            200 => {
                let mut body = Vec::new();
                while let Some(part) = response.chunk().await.context("応答を読めない")? {
                    body.extend_from_slice(&part);
                    ensure!(body.len() <= MAX_REPORT, "応答が大きすぎる");
                }
                let report: Report = serde_json::from_slice(&body).context("応答を読めない")?;
                let stats = report.data.attributes.last_analysis_stats;
                Some(Level::from_stats(stats.malicious, stats.suspicious))
            }
            // VirusTotal に記録が無い。引いたことは覚えて、しばらく聞き直さない
            404 => None,
            401 | 403 => {
                self.block(Duration::from_secs(3600));
                bail!("API キーが受け付けられない (HTTP {status})。1 時間は問い合わせない");
            }
            429 => {
                self.block(Duration::from_secs(600));
                bail!("回数の上限に達した (HTTP 429)。10 分は問い合わせない");
            }
            _ => {
                self.block(Duration::from_secs(60));
                bail!("HTTP {status}");
            }
        };
        let checked_at = now_millis();
        sqlx::query(
            "INSERT INTO ip_reputation (ip, level, checked_at) VALUES (?, ?, ?) \
             ON CONFLICT (ip) DO UPDATE SET level = excluded.level, checked_at = excluded.checked_at",
        )
        .bind(ip.to_string())
        .bind(level.map(Level::as_str))
        .bind(checked_at)
        .execute(&self.pool)
        .await?;
        Ok(Some(Cached { level, checked_at }))
    }

    fn blocked(&self) -> bool {
        let until = self.blocked_until.lock().unwrap();
        until.is_some_and(|t| Instant::now() < t)
    }

    fn block(&self, time: Duration) {
        *self.blocked_until.lock().unwrap() = Some(Instant::now() + time);
    }

    /// 回数の枠を 1 つ取る。`serve` と `mcp` が別のプロセスでも、同じデータベースで数える
    async fn reserve(&self, day_limit: i64) -> Result<bool> {
        let now = now_millis();
        sqlx::query("DELETE FROM vt_requests WHERE ts <= ?")
            .bind(now - 86_400_000)
            .execute(&self.pool)
            .await?;
        let done = sqlx::query(
            "INSERT INTO vt_requests (ts) SELECT ?1 \
             WHERE (SELECT COUNT(*) FROM vt_requests WHERE ts > ?2) < ?3 \
               AND (SELECT COUNT(*) FROM vt_requests WHERE ts > ?4) < ?5",
        )
        .bind(now)
        .bind(now - 60_000)
        .bind(self.settings.requests_per_minute)
        .bind(now - 86_400_000)
        .bind(day_limit)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// この 24 時間で件数の多い送信元のうち、まだ引いていないものを 1 つ引く。
    /// 引いたら `true`
    pub async fn refresh_one(&self, queries: &Queries) -> Result<bool> {
        if !self.enabled() || self.settings.auto_top <= 0 || self.blocked() {
            return Ok(false);
        }
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let range = TimeRange::resolve(Some("24h"), None, None, now)?;
        let top = queries
            .aggregate(
                range,
                &Aggregate {
                    group_by: vec![Dim::SrcIp],
                    filter: Filter::default(),
                    limit: self.settings.auto_top,
                    ..Aggregate::default()
                },
            )
            .await?;
        let ips: Vec<IpAddr> = top
            .rows
            .iter()
            .filter_map(|row| row.keys.first()?.as_str()?.parse().ok())
            .filter(|&ip| self.eligible(ip))
            .collect();
        let known = self.load(&ips).await?;
        let Some(&next) = ips
            .iter()
            .find(|ip| !known.get(ip).is_some_and(|c| self.fresh(c)))
        else {
            return Ok(false);
        };
        // 人が送信元のページを開いたとき用に、1 日の枠の 1 割を残す
        let limit =
            self.settings.requests_per_day - self.settings.requests_per_day / RESERVE_DIVISOR;
        Ok(self.fetch(next, limit).await?.is_some())
    }

    /// `serve` の裏で、件数の多い送信元を少しずつ引き続ける
    pub async fn run_auto(self: std::sync::Arc<Self>, queries: Queries) {
        if !self.enabled() || self.settings.auto_top <= 0 {
            return;
        }
        let mut tick = tokio::time::interval(AUTO_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tick.tick().await;
            if let Err(e) = self.refresh_one(&queries).await {
                tracing::warn!("VirusTotal の自動の問い合わせ: {e:#}");
            }
        }
    }
}

#[derive(Deserialize)]
struct Report {
    data: ReportData,
}

#[derive(Deserialize)]
struct ReportData {
    attributes: ReportAttributes,
}

#[derive(Deserialize)]
struct ReportAttributes {
    #[serde(default)]
    last_analysis_stats: Stats,
}

#[derive(Default, Deserialize)]
struct Stats {
    #[serde(default)]
    malicious: i64,
    #[serde(default)]
    suspicious: i64,
}

fn now_millis() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

/// 外のアドレスか。内側、自分自身、リンクローカル、文書用、予約済みなどは違う
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_public_v4(ip),
        IpAddr::V6(ip) => match ip.to_ipv4_mapped() {
            Some(v4) => is_public_v4(v4),
            None => is_public_v6(ip),
        },
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        // 100.64.0.0/10 (事業者の中の共有アドレス。Tailscale もここを使う)
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        // 192.0.0.0/24 (IETF の予約)
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        // 198.18.0.0/15 (性能試験用)
        || (o[0] == 198 && (o[1] & 0xfe) == 18)
        // 240.0.0.0/4 (予約)
        || o[0] >= 240)
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // fc00::/7 (内側)
        || (s[0] & 0xfe00) == 0xfc00
        // fe80::/10 (リンクローカル)
        || (s[0] & 0xffc0) == 0xfe80
        // 2001:db8::/32 (文書用)
        || (s[0] == 0x2001 && s[1] == 0x0db8))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_from_engine_counts() {
        assert_eq!(Level::from_stats(0, 0), Level::Green);
        assert_eq!(Level::from_stats(0, 1), Level::Yellow);
        assert_eq!(Level::from_stats(2, 0), Level::Yellow);
        assert_eq!(Level::from_stats(3, 0), Level::Red);
        assert_eq!(Level::from_stats(12, 4), Level::Red);
    }

    #[test]
    fn only_public_addresses_are_eligible() {
        let public = ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "100.63.0.1"];
        let not_public = [
            "10.0.0.1",
            "172.16.5.4",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "100.127.255.254",
            "203.0.113.5",
            "198.18.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "255.255.255.255",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "fd00::1",
            "2001:db8::1",
            "::ffff:192.168.1.1",
        ];
        for ip in public {
            assert!(is_public(ip.parse().unwrap()), "{ip}");
        }
        for ip in not_public {
            assert!(!is_public(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn secret_is_not_printed() {
        let settings = Settings {
            api_key: Some(Secret::new("0123456789abcdef")),
            ..Settings::default()
        };
        let text = format!("{settings:?}");
        assert!(!text.contains("0123456789abcdef"), "{text}");
        assert!(text.contains("***"));
    }
}
