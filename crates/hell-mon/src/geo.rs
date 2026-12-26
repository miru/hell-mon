//! 送信元アドレスから国と都市 (GeoIP)、組織 (AS 番号と名前) を引く。
//!
//! データベースは MaxMind DB 形式 (`.mmdb`) のファイルで、国と都市は GeoLite2 City でも DB-IP の
//! City Lite でも、組織は GeoLite2 ASN でも DB-IP の ASN Lite でも読める。2 つは別のファイルで、
//! 片方だけでも動く。引くのは集計を返すときで、保存するイベントには書き込まない。
//! データベースを入れ替えれば、過去のイベントも新しい内容で引き直される。

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use anyhow::{Context, Result};
use maxminddb::geoip2;
use serde::Serialize;
use serde_json::Value;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use utoipa::ToSchema;

use crate::query::{AggregateRow, TimeRange};

/// 宛先アドレスから引いた場所を覚えておく時間
const HOME_TTL: Duration = Duration::from_secs(3600);
/// ファイルが入れ替わっていないかを確かめる間隔
const RECHECK: Duration = Duration::from_secs(60);
/// 組織の名前の長さの上限 (文字)
const MAX_ORG_CHARS: usize = 200;

/// アドレスから引いた場所
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Place {
    /// 国のコード (ISO 3166-1 の 2 文字。`JP` など)
    pub country_code: Option<String>,
    /// 国の名前。データベースに日本語があれば日本語、無ければ英語
    pub country: Option<String>,
    /// 都市の名前。分からなければ無い
    pub city: Option<String>,
    pub lat: f64,
    pub lon: f64,
}

/// アドレスを配っているネットワーク (AS) と、それを持つ組織。通信事業者やクラウドのことが多く、
/// 攻撃した人の名前ではない
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Network {
    /// AS 番号
    pub asn: u32,
    /// 組織の名前。分からなければ null
    pub org: Option<String>,
}

/// 1 つのアドレスから引けたもの
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Origin {
    pub place: Option<Place>,
    pub network: Option<Network>,
}

/// 線が集まる先 (ログを出しているサーバーの場所)
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct Home {
    pub lat: f64,
    pub lon: f64,
    pub label: Option<String>,
    /// `config` (設定ファイルに書いた場所) か `dst_ip` (いちばん多い宛先アドレスから引いた場所)
    #[schema(value_type = String)]
    pub source: &'static str,
}

/// 読んでいるデータベース
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct DatabaseInfo {
    /// データベースの種類 (`GeoLite2-City`、`DBIP-City-Lite` など)
    pub kind: String,
    /// データベースが作られた時刻
    pub built: Option<String>,
}

struct Mmdb {
    reader: maxminddb::Reader<Vec<u8>>,
    mtime: Option<SystemTime>,
    info: DatabaseInfo,
}

enum Source<T> {
    None,
    Mmdb(Box<Mmdb>),
    /// 試験用の決まった表
    Table(HashMap<IpAddr, T>),
}

struct State<T> {
    source: Source<T>,
    checked: Instant,
}

/// 1 つのデータベース。`T` は 1 つのアドレスから引けるもの。ファイルが入れ替わったら読み直す
struct Database<T> {
    path: Option<PathBuf>,
    decode: fn(&maxminddb::Reader<Vec<u8>>, IpAddr) -> Option<T>,
    state: RwLock<State<T>>,
}

pub struct Geo {
    places: Database<Place>,
    networks: Database<Network>,
    home: Option<Home>,
    /// ホストごとに設定ファイルに書いた場所
    homes: HashMap<String, Home>,
    /// ホストごとに宛先アドレスから引いた場所 (設定に無いとき)。見つかったものだけ覚える。
    /// キーはホスト名 (ホストの無いログは空の文字列)
    detected: Mutex<HashMap<String, (Instant, Home)>>,
}

impl std::fmt::Debug for Geo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Geo")
            .field("places", &self.places.path)
            .field("networks", &self.networks.path)
            .finish()
    }
}

impl Geo {
    /// データベース無し。何を引いても「分からない」になる
    pub fn disabled() -> Self {
        Self::with(Database::new(None, Source::None, lookup_place), None)
    }

    /// 設定のファイルを開く。ファイルが無い、壊れているときは警告を出して、無しで動く
    /// (あとからファイルを置けば、再起動しなくても読む)
    pub fn open(path: Option<PathBuf>, home: Option<Home>) -> Self {
        Self::with(Database::open(path, lookup_place, "地図は出ない"), home)
    }

    /// 決まった表で引く (試験用)
    pub fn table(places: impl IntoIterator<Item = (IpAddr, Place)>, home: Option<Home>) -> Self {
        let table = Source::Table(places.into_iter().collect());
        Self::with(Database::new(None, table, lookup_place), home)
    }

    fn with(places: Database<Place>, home: Option<Home>) -> Self {
        Geo {
            places,
            networks: Database::new(None, Source::None, lookup_network),
            home,
            homes: HashMap::new(),
            detected: Mutex::new(HashMap::new()),
        }
    }

    /// 組織を引くデータベースも開く。読めないときの扱いは [`Geo::open`] と同じ
    pub fn with_asn(mut self, path: Option<PathBuf>) -> Self {
        let without = "送信元の組織は出ない (tools/fetch-geoip.sh で取れる)";
        self.networks = Database::open(path, lookup_network, without);
        self
    }

    /// 組織を決まった表で引く (試験用)
    pub fn with_networks(mut self, networks: impl IntoIterator<Item = (IpAddr, Network)>) -> Self {
        let table = Source::Table(networks.into_iter().collect());
        self.networks = Database::new(None, table, lookup_network);
        self
    }

    /// ホストごとの場所 (設定ファイルの `[geoip.homes]`) を持たせる
    pub fn with_homes(mut self, homes: HashMap<String, Home>) -> Self {
        self.homes = homes;
        self
    }

    /// 前にそのホストの宛先アドレスから引いた場所。無いか古ければ `None` (引き直す)
    pub fn detected_home(&self, host: Option<&str>) -> Option<Home> {
        let detected = self.detected.lock().unwrap();
        match detected.get(host.unwrap_or("")) {
            Some((at, home)) if at.elapsed() < HOME_TTL => Some(home.clone()),
            _ => None,
        }
    }

    pub fn set_detected_home(&self, host: Option<&str>, home: Home) {
        self.detected
            .lock()
            .unwrap()
            .insert(host.unwrap_or("").to_owned(), (Instant::now(), home));
    }

    /// 設定ファイルに書いた、線が集まる先 (ホストごとに書いていないホストの分)
    pub fn home(&self) -> Option<&Home> {
        self.home.as_ref()
    }

    /// そのホストについて設定ファイルに書いた場所。ホストごとのものが無ければ `home`
    pub fn configured_home(&self, host: Option<&str>) -> Option<&Home> {
        host.and_then(|h| self.homes.get(h)).or(self.home.as_ref())
    }

    /// 国と都市のデータベース
    pub fn info(&self) -> Option<DatabaseInfo> {
        self.places.info()
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<Place> {
        self.lookup_many(&[ip]).pop().flatten()
    }

    /// まとめて引く。結果は渡した順
    pub fn lookup_many(&self, ips: &[IpAddr]) -> Vec<Option<Place>> {
        self.places.lookup_many(ips)
    }

    /// 組織のデータベース
    pub fn asn_info(&self) -> Option<DatabaseInfo> {
        self.networks.info()
    }

    pub fn network(&self, ip: IpAddr) -> Option<Network> {
        self.networks(&[ip]).pop().flatten()
    }

    /// 組織をまとめて引く。結果は渡した順
    pub fn networks(&self, ips: &[IpAddr]) -> Vec<Option<Network>> {
        self.networks.lookup_many(ips)
    }

    /// 国と都市、組織を両方引く。結果は渡した順
    pub fn origins(&self, ips: &[IpAddr]) -> Vec<Origin> {
        let places = self.lookup_many(ips).into_iter();
        places
            .zip(self.networks(ips))
            .map(|(place, network)| Origin { place, network })
            .collect()
    }
}

impl<T: Clone> Database<T> {
    fn new(
        path: Option<PathBuf>,
        source: Source<T>,
        decode: fn(&maxminddb::Reader<Vec<u8>>, IpAddr) -> Option<T>,
    ) -> Self {
        Database {
            path,
            decode,
            state: RwLock::new(State {
                source,
                checked: Instant::now(),
            }),
        }
    }

    /// ファイルを開く。読めなければ警告 (`without` は、無いと何ができないか) を出して、無しで動く
    fn open(
        path: Option<PathBuf>,
        decode: fn(&maxminddb::Reader<Vec<u8>>, IpAddr) -> Option<T>,
        without: &str,
    ) -> Self {
        let source = match &path {
            Some(p) => match load(p) {
                Ok(db) => {
                    tracing::info!("GeoIP: {} ({})", p.display(), db.info.kind);
                    Source::Mmdb(Box::new(db))
                }
                Err(e) => {
                    tracing::warn!("GeoIP のデータベースを読めないので、{without}: {e:#}");
                    Source::None
                }
            },
            None => Source::None,
        };
        Self::new(path, source, decode)
    }

    /// ファイルが入れ替わっていたら読み直す。確かめるのは 1 分に 1 回まで
    fn refresh(&self) {
        let Some(path) = &self.path else { return };
        {
            let state = self.state.read().unwrap();
            if state.checked.elapsed() < RECHECK {
                return;
            }
        }
        let mut state = self.state.write().unwrap();
        if state.checked.elapsed() < RECHECK {
            return;
        }
        state.checked = Instant::now();
        let mtime = std::fs::metadata(path).and_then(|m| m.modified()).ok();
        let current = match &state.source {
            Source::Mmdb(db) => db.mtime,
            _ => None,
        };
        if mtime.is_none() || mtime == current {
            return;
        }
        match load(path) {
            Ok(db) => {
                tracing::info!("GeoIP を読み直した: {} ({})", path.display(), db.info.kind);
                state.source = Source::Mmdb(Box::new(db));
            }
            // 書きかけのファイルかもしれない。前のものを使い続け、次の回にまた試す
            Err(e) => tracing::warn!("GeoIP のデータベースを読み直せない: {e:#}"),
        }
    }

    fn info(&self) -> Option<DatabaseInfo> {
        self.refresh();
        match &self.state.read().unwrap().source {
            Source::None => None,
            Source::Mmdb(db) => Some(db.info.clone()),
            Source::Table(_) => Some(DatabaseInfo {
                kind: "table".into(),
                built: None,
            }),
        }
    }

    fn lookup_many(&self, ips: &[IpAddr]) -> Vec<Option<T>> {
        self.refresh();
        let state = self.state.read().unwrap();
        ips.iter()
            .map(|&ip| match &state.source {
                Source::None => None,
                Source::Table(table) => table.get(&ip).cloned(),
                Source::Mmdb(db) => (self.decode)(&db.reader, ip),
            })
            .collect()
    }
}

fn load(path: &Path) -> Result<Mmdb> {
    let reader = maxminddb::Reader::open_readfile(path)
        .with_context(|| format!("{} を開けない", path.display()))?;
    let meta = reader.metadata();
    let built = i64::try_from(meta.build_epoch)
        .ok()
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok())
        .and_then(|t| t.format(&Rfc3339).ok());
    let info = DatabaseInfo {
        kind: meta.database_type.clone(),
        built,
    };
    Ok(Mmdb {
        mtime: std::fs::metadata(path).and_then(|m| m.modified()).ok(),
        reader,
        info,
    })
}

fn lookup_place(reader: &maxminddb::Reader<Vec<u8>>, ip: IpAddr) -> Option<Place> {
    // 載っていないアドレス (内側のアドレスなど) と、読めない記録は「分からない」にする
    let city: geoip2::City = reader.lookup(ip).ok()?.decode().ok()??;
    let (lat, lon) = (city.location.latitude?, city.location.longitude?);
    let name = |n: &geoip2::Names| n.japanese.or(n.english).map(str::to_owned);
    Some(Place {
        country_code: city.country.iso_code.map(str::to_owned),
        country: name(&city.country.names),
        city: name(&city.city.names),
        lat,
        lon,
    })
}

fn lookup_network(reader: &maxminddb::Reader<Vec<u8>>, ip: IpAddr) -> Option<Network> {
    let asn: geoip2::Asn = reader.lookup(ip).ok()?.decode().ok()??;
    Some(Network {
        asn: asn.autonomous_system_number?,
        org: asn.autonomous_system_organization.and_then(org_name),
    })
}

/// 組織の名前を 1 行の読める文字列にする。名前は番号を持つ人が登録したもので、何でも書ける
fn org_name(name: &str) -> Option<String> {
    let shown: String = name
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !crate::mcp::is_hidden(*c))
        .take(MAX_ORG_CHARS)
        .collect();
    let shown = shown.trim();
    (!shown.is_empty()).then(|| shown.to_owned())
}

/// 種類と動きごとの件数
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MapGroup {
    pub kind: String,
    pub action: Option<String>,
    pub count: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MapIp {
    pub ip: String,
    pub count: i64,
}

/// 地図の 1 点。同じ国の同じ都市の送信元をまとめたもの
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MapPlace {
    #[serde(flatten)]
    pub place: Place,
    pub count: i64,
    /// 送信元アドレスの種類の数
    pub src_ips: i64,
    /// 多い順
    pub groups: Vec<MapGroup>,
    /// 件数の多い送信元。5 つまで
    pub top_ips: Vec<MapIp>,
    /// 宛先のホストごとの件数。多い順
    pub hosts: Vec<MapHost>,
}

/// 宛先のホストごとの件数
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MapHost {
    /// ホスト名。ログにホストが無いものは null
    pub host: Option<String>,
    pub count: i64,
}

/// ホストと、その場所 (線が集まる先)
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct HostHome {
    /// ホスト名。ログにホストが無いものは null
    pub host: Option<String>,
    /// 場所の分かった送信元からの件数
    pub count: i64,
    /// 分からなければ null
    pub home: Option<Home>,
}

#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct MapCountry {
    pub code: Option<String>,
    pub name: Option<String>,
    pub count: i64,
    pub src_ips: i64,
    /// 多い順
    pub groups: Vec<MapGroup>,
}

/// 送信元の場所ごとの件数
#[derive(Debug, Clone, PartialEq, Serialize, ToSchema)]
pub struct GeoMap {
    pub range: TimeRange,
    /// GeoIP のデータベースを読めているか。false のとき `places` と `countries` は空
    pub available: bool,
    pub database: Option<DatabaseInfo>,
    /// 線が集まる先。ホストが 1 つならその場所、いくつもあれば件数のいちばん多いホストの場所。
    /// ホストごとの場所は `homes`
    pub home: Option<Home>,
    /// ホストごとの場所。件数の多い順。点の `hosts` と合わせて、どこからどのホストへ来たかの線を引く
    pub homes: Vec<HostHome>,
    /// 送信元アドレスのあるイベントの件数
    pub total: i64,
    /// そのうち場所が分かったもの
    pub located: i64,
    /// 送信元アドレスが多すぎて、件数の少ないものを数えていない
    pub truncated: bool,
    /// 件数の多い順。`limit` まで
    pub places: Vec<MapPlace>,
    /// 件数の多い順。すべての国
    pub countries: Vec<MapCountry>,
}

#[derive(Default)]
struct Acc {
    count: i64,
    ips: HashMap<String, i64>,
    groups: HashMap<(String, Option<String>), i64>,
    hosts: HashMap<Option<String>, i64>,
}

impl Acc {
    fn add(&mut self, ip: &str, kind: &str, action: Option<&str>, host: Option<&str>, count: i64) {
        self.count += count;
        *self.hosts.entry(host.map(str::to_owned)).or_default() += count;
        *self.ips.entry(ip.to_owned()).or_default() += count;
        *self
            .groups
            .entry((kind.to_owned(), action.map(str::to_owned)))
            .or_default() += count;
    }

    fn groups(&self) -> Vec<MapGroup> {
        let mut groups: Vec<MapGroup> = self
            .groups
            .iter()
            .map(|((kind, action), &count)| MapGroup {
                kind: kind.clone(),
                action: action.clone(),
                count,
            })
            .collect();
        groups.sort_by(|a, b| (b.count, &a.kind, &a.action).cmp(&(a.count, &b.kind, &b.action)));
        groups
    }

    fn hosts(&self) -> Vec<MapHost> {
        let mut hosts: Vec<MapHost> = self
            .hosts
            .iter()
            .map(|(host, &count)| MapHost {
                host: host.clone(),
                count,
            })
            .collect();
        hosts.sort_by(|a, b| (b.count, &a.host).cmp(&(a.count, &b.host)));
        hosts
    }

    fn top_ips(&self, n: usize) -> Vec<MapIp> {
        let mut ips: Vec<MapIp> = self
            .ips
            .iter()
            .map(|(ip, &count)| MapIp {
                ip: ip.clone(),
                count,
            })
            .collect();
        ips.sort_by(|a, b| (b.count, &a.ip).cmp(&(a.count, &b.ip)));
        ips.truncate(n);
        ips
    }
}

/// 場所をまとめるキー。都市が分かればその名前、分からなければ座標 (0.1 度の升目)
fn place_key(p: &Place) -> (Option<String>, String) {
    let spot = match &p.city {
        Some(city) => city.clone(),
        None => format!("@{:.1},{:.1}", p.lat, p.lon),
    };
    (p.country_code.clone(), spot)
}

impl Geo {
    /// `src_ip`、`kind`、`action` (と `host`) で集計した行を、場所ごとにまとめる
    pub fn map(&self, range: TimeRange, rows: &[AggregateRow], limit: usize) -> GeoMap {
        let database = self.info();
        let mut total = 0;
        let mut located = 0;
        let mut places: HashMap<(Option<String>, String), (Place, Acc)> = HashMap::new();
        let mut countries: HashMap<Option<String>, (Option<String>, Acc)> = HashMap::new();
        let mut cache: HashMap<&str, Option<Place>> = HashMap::new();
        let mut all = Acc::default();

        for row in rows {
            let (ip, kind, action, host) = match row.keys.as_slice() {
                [Value::String(ip), kind, action] => (ip, kind, action, None),
                [Value::String(ip), kind, action, host] => (ip, kind, action, host.as_str()),
                _ => continue,
            };
            total += row.value;
            let place = cache
                .entry(ip.as_str())
                .or_insert_with(|| ip.parse().ok().and_then(|ip| self.lookup(ip)));
            let Some(place) = place else { continue };
            located += row.value;
            let (kind, action) = (kind.as_str().unwrap_or(""), action.as_str());
            places
                .entry(place_key(place))
                .or_insert_with(|| (place.clone(), Acc::default()))
                .1
                .add(ip, kind, action, host, row.value);
            countries
                .entry(place.country_code.clone())
                .or_insert_with(|| (place.country.clone(), Acc::default()))
                .1
                .add(ip, kind, action, host, row.value);
            all.add(ip, kind, action, host, row.value);
        }

        let mut places: Vec<MapPlace> = places
            .into_values()
            .map(|(place, acc)| MapPlace {
                place,
                count: acc.count,
                src_ips: acc.ips.len() as i64,
                groups: acc.groups(),
                top_ips: acc.top_ips(5),
                hosts: acc.hosts(),
            })
            .collect();
        places.sort_by(|a, b| {
            (b.count, &a.place.country_code, &a.place.city).cmp(&(
                a.count,
                &b.place.country_code,
                &b.place.city,
            ))
        });
        places.truncate(limit);

        let mut countries: Vec<MapCountry> = countries
            .into_iter()
            .map(|(code, (name, acc))| MapCountry {
                code,
                name,
                count: acc.count,
                src_ips: acc.ips.len() as i64,
                groups: acc.groups(),
            })
            .collect();
        countries.sort_by(|a, b| (b.count, &a.code).cmp(&(a.count, &b.code)));

        // 場所は設定に書いたものだけ。宛先アドレスから引く分は呼ぶ側 (web) が埋める
        let homes: Vec<HostHome> = all
            .hosts()
            .into_iter()
            .map(|h| HostHome {
                home: self.configured_home(h.host.as_deref()).cloned(),
                host: h.host,
                count: h.count,
            })
            .collect();
        GeoMap {
            range,
            available: database.is_some(),
            database,
            home: homes
                .first()
                .map_or_else(|| self.home.clone(), |h| h.home.clone()),
            homes,
            total,
            located,
            truncated: false,
            places,
            countries,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn place(code: &str, city: Option<&str>, lat: f64, lon: f64) -> Place {
        Place {
            country_code: Some(code.into()),
            country: Some(code.into()),
            city: city.map(str::to_owned),
            lat,
            lon,
        }
    }

    fn row(ip: &str, kind: &str, action: &str, value: i64) -> AggregateRow {
        AggregateRow {
            t: None,
            keys: vec![json!(ip), json!(kind), json!(action)],
            value,
        }
    }

    #[test]
    fn groups_rows_by_city_and_country() {
        let geo = Geo::table(
            [
                (
                    "203.0.113.5".parse().unwrap(),
                    place("NL", Some("Amsterdam"), 52.4, 4.9),
                ),
                (
                    "203.0.113.6".parse().unwrap(),
                    place("NL", Some("Amsterdam"), 52.4, 4.9),
                ),
                ("203.0.113.7".parse().unwrap(), place("NL", None, 52.0, 5.0)),
                (
                    "198.51.100.1".parse().unwrap(),
                    place("US", Some("Ashburn"), 39.0, -77.5),
                ),
            ],
            None,
        );
        let rows = [
            row("203.0.113.5", "firewall", "drop", 10),
            row("203.0.113.5", "sshd", "login_fail", 3),
            row("203.0.113.6", "firewall", "drop", 2),
            row("203.0.113.7", "firewall", "drop", 1),
            row("198.51.100.1", "sshd", "login_fail", 4),
            row("10.0.0.1", "firewall", "drop", 100),
        ];
        let range = TimeRange { from: 0, to: 60 };
        let map = geo.map(range, &rows, 10);
        assert!(map.available);
        assert_eq!((map.total, map.located), (120, 20));
        assert_eq!(map.places.len(), 3);
        let ams = &map.places[0];
        assert_eq!(ams.place.city.as_deref(), Some("Amsterdam"));
        assert_eq!((ams.count, ams.src_ips), (15, 2));
        assert_eq!(ams.groups[0].kind, "firewall");
        assert_eq!(ams.groups[0].count, 12);
        assert_eq!(ams.top_ips[0].ip, "203.0.113.5");
        assert_eq!(map.countries[0].code.as_deref(), Some("NL"));
        assert_eq!((map.countries[0].count, map.countries[0].src_ips), (16, 3));
        // 上限で切っても、国の合計は変わらない
        let cut = geo.map(range, &rows, 1);
        assert_eq!(cut.places.len(), 1);
        assert_eq!(cut.countries.len(), 2);
    }

    #[test]
    fn without_database_nothing_is_located() {
        let geo = Geo::disabled();
        let map = geo.map(
            TimeRange { from: 0, to: 60 },
            &[row("203.0.113.5", "firewall", "drop", 10)],
            10,
        );
        assert!(!map.available);
        assert_eq!((map.total, map.located), (10, 0));
        assert!(map.places.is_empty());
        // 無いファイルを指していても、起動は止めない
        let missing = Geo::open(Some("/nonexistent/geo.mmdb".into()), None);
        assert!(missing.info().is_none());
        assert_eq!(missing.lookup("203.0.113.5".parse().unwrap()), None);
    }

    /// MaxMind DB 形式の小さなファイル (IPv4 のアドレスごとに AS 番号と組織名) を作る
    fn asn_mmdb(rows: &[(&str, u32, Option<&str>)]) -> Vec<u8> {
        fn text(out: &mut Vec<u8>, s: &str) {
            match s.len() {
                n if n < 29 => out.push(2 << 5 | n as u8),
                n if n < 285 => out.extend([2 << 5 | 29, (n - 29) as u8]),
                n => {
                    out.push(2 << 5 | 30);
                    out.extend(((n - 285) as u16).to_be_bytes());
                }
            }
            out.extend(s.as_bytes());
        }
        fn u16_(out: &mut Vec<u8>, n: u16) {
            out.push(5 << 5 | 2);
            out.extend(n.to_be_bytes());
        }
        fn u32_(out: &mut Vec<u8>, n: u32) {
            out.push(6 << 5 | 4);
            out.extend(n.to_be_bytes());
        }

        // 先にデータを並べ、木の葉にはその位置を入れる
        let mut data = Vec::new();
        let mut nodes: Vec<[Option<(bool, u32)>; 2]> = vec![[None; 2]];
        for (ip, asn, org) in rows {
            let at = data.len() as u32;
            data.push(7 << 5 | (1 + u8::from(org.is_some())));
            text(&mut data, "autonomous_system_number");
            u32_(&mut data, *asn);
            if let Some(org) = org {
                text(&mut data, "autonomous_system_organization");
                text(&mut data, org);
            }
            let bits = u32::from(ip.parse::<std::net::Ipv4Addr>().unwrap());
            let mut node = 0;
            for i in (0..32).rev() {
                let side = (bits >> i & 1) as usize;
                if i == 0 {
                    nodes[node][side] = Some((true, at));
                } else {
                    let next = match nodes[node][side] {
                        Some((_, next)) => next,
                        None => {
                            nodes.push([None; 2]);
                            nodes.len() as u32 - 1
                        }
                    };
                    nodes[node][side] = Some((false, next));
                    node = next as usize;
                }
            }
        }
        let count = nodes.len() as u32;
        let mut out = Vec::new();
        for record in nodes.iter().flatten() {
            let value = match record {
                None => count,
                Some((false, next)) => *next,
                Some((true, at)) => count + 16 + at,
            };
            out.extend(&value.to_be_bytes()[1..]);
        }
        out.extend([0; 16]);
        out.extend(data);
        out.extend(b"\xab\xcd\xefMaxMind.com");
        out.push(7 << 5 | 9);
        text(&mut out, "binary_format_major_version");
        u16_(&mut out, 2);
        text(&mut out, "binary_format_minor_version");
        u16_(&mut out, 0);
        text(&mut out, "build_epoch");
        out.extend([8, 2]);
        out.extend(1_796_000_000u64.to_be_bytes());
        text(&mut out, "database_type");
        text(&mut out, "DBIP-ASN-Lite");
        text(&mut out, "description");
        out.push(7 << 5);
        text(&mut out, "ip_version");
        u16_(&mut out, 4);
        text(&mut out, "languages");
        out.extend([0, 4]);
        text(&mut out, "node_count");
        u32_(&mut out, count);
        text(&mut out, "record_size");
        u16_(&mut out, 24);
        out
    }

    #[test]
    fn reads_networks_from_an_asn_database() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asn.mmdb");
        let long = "x".repeat(500);
        std::fs::write(
            &path,
            asn_mmdb(&[
                ("203.0.113.5", 64500, Some("Example Hosting B.V.")),
                ("203.0.113.6", 64501, None),
                // 登録された名前は外から来た文字列。見えない文字と、長すぎる名前を通さない
                (
                    "203.0.113.7",
                    64502,
                    Some("Evil\u{1b}[31m\u{202e}Org\nnext\u{200b}"),
                ),
                ("203.0.113.8", 64503, Some(&long)),
                ("203.0.113.9", 64504, Some(" \n ")),
            ]),
        )
        .unwrap();
        let geo = Geo::disabled().with_asn(Some(path));
        let info = geo.asn_info().unwrap();
        assert_eq!(info.kind, "DBIP-ASN-Lite");
        assert_eq!(info.built.as_deref(), Some("2026-11-30T00:53:20Z"));
        // 国と都市のデータベースとは別。片方だけでも動く
        assert!(geo.info().is_none());

        let get = |ip: &str| geo.network(ip.parse().unwrap());
        let network = |asn, org: Option<&str>| {
            Some(Network {
                asn,
                org: org.map(str::to_owned),
            })
        };
        assert_eq!(
            get("203.0.113.5"),
            network(64500, Some("Example Hosting B.V."))
        );
        assert_eq!(get("203.0.113.6"), network(64501, None));
        assert_eq!(get("203.0.113.7"), network(64502, Some("Evil[31mOrg next")));
        assert_eq!(
            get("203.0.113.8").unwrap().org.unwrap().chars().count(),
            MAX_ORG_CHARS
        );
        assert_eq!(get("203.0.113.9"), network(64504, None));
        assert_eq!(get("10.0.0.1"), None);
        assert_eq!(get("2001:db8::1"), None);
    }

    #[test]
    fn a_missing_or_broken_asn_database_does_not_stop_the_rest() {
        let missing = Geo::disabled().with_asn(Some("/nonexistent/asn.mmdb".into()));
        assert!(missing.asn_info().is_none());
        assert_eq!(missing.network("203.0.113.5".parse().unwrap()), None);
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("asn.mmdb");
        std::fs::write(&path, "<html>not a database</html>").unwrap();
        assert!(Geo::disabled().with_asn(Some(path)).asn_info().is_none());
    }
}
