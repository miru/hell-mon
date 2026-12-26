//! 設定ファイル (`config.toml`)。例はリポジトリの `config.example.toml`。
//! 項目を足したり既定の値を変えたりしたら、説明書の `docs/config.md` も直す。

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::arrival::{ArrivalWatch, MINUTES_RANGE};
use crate::audit::AuditWatch;
use crate::auth::valid_name;
use crate::blocks::{BlockHours, HOURS_RANGE};
use crate::findings::AuditReports;
use crate::reputation::{Secret, Settings, API_KEY_ENV};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// SQLite のファイル。先頭の `~/` はホームに置き換える
    pub database: PathBuf,
    #[serde(default, rename = "pipeline")]
    pub pipelines: Vec<Pipeline>,
    #[serde(default)]
    pub server: Server,
    #[serde(default)]
    pub geoip: GeoIp,
    #[serde(default)]
    pub mcp: Mcp,
    #[serde(default)]
    pub blocks: Blocks,
    #[serde(default)]
    pub virustotal: VirusTotal,
    #[serde(default)]
    pub formats: Formats,
    #[serde(default)]
    pub sshd: Sshd,
    /// 書いたときだけ `hell-mon receive` が使える
    pub receive: Option<Receive>,
    /// 書いたときだけ、毎日の監査が止まっていないかを見る
    pub audit: Option<Audit>,
    #[serde(default)]
    pub arrival: Arrival,
    /// 書いたときだけ、画面から手動で遮断し、解除できる
    pub manual_block: Option<ManualBlock>,
}

/// 画面からの手動の遮断と解除。押したときだけ、サーバーに SSH で命じる。
/// サーバーの側は hell-audit の `hell_defense_manual`
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManualBlock {
    /// 命じるためだけに作った秘密鍵。持ち主だけが読めるようにしておく (chmod 600)。
    /// 先頭の `~/` はホームに置き換える
    pub key: PathBuf,
    /// サーバーのホスト鍵を書いたファイル。ここに無い鍵のサーバーにはつながない。
    /// 先頭の `~/` はホームに置き換える
    pub known_hosts: PathBuf,
    /// 命じられるサーバー。キーはログのホスト名 (`[manual_block.hosts.web1]`)
    pub hosts: BTreeMap<String, ControlHost>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControlHost {
    /// つなぐ先のアドレスか名前
    pub address: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    #[serde(default = "default_ssh_user")]
    pub user: String,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_ssh_user() -> String {
    "hell-block".into()
}

impl ManualBlock {
    /// ssh の引数にするので、別の意味に読まれるものを断る
    fn check(&self) -> Result<()> {
        for (name, path) in [("key", &self.key), ("known_hosts", &self.known_hosts)] {
            let text = path.to_str().unwrap_or_default();
            // ssh は % と $ を置き換え、引用符と \ を特別に読む
            let special = |c: char| matches!(c, '"' | '\'' | '\\' | '%' | '$') || c.is_control();
            if !path.is_absolute() || text.is_empty() || text.contains(special) {
                bail!("[manual_block] {name} は / か ~/ で始まる場所にする (引用符、\\、%、$ は使えない)");
            }
        }
        if self.hosts.is_empty() {
            bail!("[manual_block.hosts] に、命じるサーバーを 1 つは書く");
        }
        for (name, host) in &self.hosts {
            let plain = |text: &str, more: &str| {
                text.starts_with(|c: char| c.is_ascii_alphanumeric())
                    && text.len() <= 253
                    && text
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || more.contains(c))
            };
            let address = &host.address;
            if address.parse::<std::net::IpAddr>().is_err() && !plain(address, ".-") {
                bail!("[manual_block.hosts.{name}] address はアドレスか名前で書く");
            }
            if !plain(&host.user, "._-") || host.port == 0 {
                bail!("[manual_block.hosts.{name}] user は英数字と . _ -、port は 1 から 65535");
            }
        }
        Ok(())
    }
}

/// ログが届かなくなっていないかを見る。書かなくても、既定の値で見る
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Arrival {
    /// あるホストのログがこの分数を過ぎても届かなければ、画面と MCP で知らせる。
    /// 0 なら見張らない。43200 (30 日) まで
    pub max_silent_minutes: u32,
    /// 見なくてよいホスト (やめたサーバーや、めったにログを出さない機器)
    pub ignore_hosts: Vec<String>,
}

impl Default for Arrival {
    fn default() -> Self {
        Arrival {
            max_silent_minutes: 30,
            ignore_hosts: Vec::new(),
        }
    }
}

/// 毎日の監査 (hell-audit の `tools/daily-audit.sh`) が止まっていないかを見る
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Audit {
    /// 監査が終わるたびに書く `<HELL_AUDIT_HOME>/last-run.json`。先頭の `~/` はホームに置き換える
    pub last_run: PathBuf,
    /// 最後に終わってからこの時間を過ぎたら、止まったとみなす。1 から 8760
    #[serde(default = "default_audit_hours")]
    pub max_age_hours: u32,
    /// 監査の結果が日ごとに入る `<HELL_AUDIT_HOME>/out`。書けば、管理者と `readers` のユーザーが
    /// 画面、REST API、MCP で結果を読める。先頭の `~/` はホームに置き換える
    pub out: Option<PathBuf>,
    /// 監査の結果を、管理者のほかに読めるユーザーの名前。書かなければ管理者だけ
    #[serde(default)]
    pub readers: Vec<String>,
}

/// 1 日 1 回に、半日の余裕
fn default_audit_hours() -> u32 {
    36
}

/// 監査されるサーバーの報告の受け口 (`hell-mon receive`)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Receive {
    /// 待ち受けるアドレス。書き方は `[server]` の `listen` と同じで、`https://` には
    /// `[server.tls]` の証明書を使う。このマシンの外から届くアドレスは `https://` だけ
    #[serde(deserialize_with = "one_or_many")]
    pub listen: Vec<Listen>,
    /// 報告を残す日数 (受け取った時刻から)。1 から 3650
    pub retention_days: u32,
}

impl Default for Receive {
    fn default() -> Self {
        Receive {
            listen: vec![Listen {
                addr: SocketAddr::from(([127, 0, 0, 1], 8318)),
                tls: false,
            }],
            retention_days: 90,
        }
    }
}

/// SSH のログインの読み方
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sshd {
    /// 信頼するネットワーク (CIDR)。この外からログインできたら `alert` にする。
    /// 書かなければ、プライベートアドレスと CGNAT (Tailscale) などの既定
    /// (`hell_mon_reader_auth::DEFAULT_TRUSTED_NETWORKS`)
    pub trusted_networks: Option<Vec<ipnet::IpNet>>,
}

/// 定義ファイルで書いたログの形式 (`formats/README.md`)
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Formats {
    /// 自分で書いた定義 (`*.toml`) を置くフォルダ。組み込みの定義と同じ id のものがあれば、
    /// こちらを使う。先頭の `~/` はホームに置き換える
    pub dir: Option<PathBuf>,
}

/// 送信元アドレスの評判を VirusTotal で引く。`api_key` が無ければ引かない (リンクだけ出す)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct VirusTotal {
    /// VirusTotal の API キー。環境変数 `HELL_MON_VIRUSTOTAL_API_KEY` があればそちらを使う。
    /// 表示にもログにも出さない
    pub api_key: Option<Secret>,
    /// 引いた結果を覚えておく日数。過ぎたら引き直す。1 から 90
    pub cache_days: i64,
    /// 1 分に問い合わせる回数の上限。無料のキーは 4
    pub requests_per_minute: i64,
    /// 24 時間に問い合わせる回数の上限。無料のキーは 500
    pub requests_per_day: i64,
    /// この 24 時間で件数の多い送信元を、いくつまで自動で引くか。0 なら自動では引かない。200 まで
    pub auto_top: i64,
}

impl Default for VirusTotal {
    fn default() -> Self {
        let d = Settings::default();
        VirusTotal {
            api_key: None,
            cache_days: d.cache_days,
            requests_per_minute: d.requests_per_minute,
            requests_per_day: d.requests_per_day,
            auto_top: d.auto_top,
        }
    }
}

impl VirusTotal {
    /// 問い合わせの決まり。API キーは環境変数を先に見る
    pub fn settings(&self) -> Settings {
        let from_env = std::env::var(API_KEY_ENV)
            .ok()
            .map(|key| key.trim().to_owned())
            .filter(|key| !key.is_empty())
            .map(Secret::new);
        Settings {
            api_key: from_env.or_else(|| self.api_key.clone()),
            cache_days: self.cache_days,
            requests_per_minute: self.requests_per_minute,
            requests_per_day: self.requests_per_day,
            auto_top: self.auto_top,
        }
    }
}

/// MCP サーバー (`hell-mon mcp` と `hell-mon serve` の `/mcp`)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Mcp {
    /// 1 つのツールの結果の長さの上限 (文字数)。大きくすると 1 回に読めるイベントが増えるが、
    /// AI の文脈を多く使う。10,000 から 1,000,000
    pub max_output_chars: usize,
}

impl Default for Mcp {
    fn default() -> Self {
        Mcp {
            max_output_chars: crate::mcp::DEFAULT_MAX_OUTPUT_CHARS,
        }
    }
}

/// 自動遮断の長さ (時間)。ログに書かれないので、サーバーの設定と同じ値をここにも書く。
/// 「遮断」の画面の解除予定の計算に使う。1 から 720
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Blocks {
    /// Web の探査の自動遮断 (webscan)
    pub webscan_hours: u32,
    /// ポートの走査の自動遮断 (portscan)
    pub portscan_hours: u32,
}

impl Default for Blocks {
    fn default() -> Self {
        let d = BlockHours::default();
        Blocks {
            webscan_hours: d.webscan,
            portscan_hours: d.portscan,
        }
    }
}

impl Blocks {
    pub fn hours(&self) -> BlockHours {
        BlockHours {
            webscan: self.webscan_hours,
            portscan: self.portscan_hours,
        }
    }
}

/// 送信元アドレスから国と都市 (地図に使う)、組織を引くためのデータベース
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoIp {
    /// MaxMind DB 形式 (`.mmdb`) の City データベース。GeoLite2 City か DB-IP City Lite。
    /// 書かなければ地図は出ない。先頭の `~/` はホームに置き換える
    pub database: Option<PathBuf>,
    /// 組織 (AS 番号と名前) を引く ASN のデータベース。GeoLite2 ASN か DB-IP ASN Lite。
    /// 書かなければ `database` と同じフォルダの `dbip-asn-lite.mmdb`
    pub asn_database: Option<PathBuf>,
    /// 地図で線が集まる先 (サーバーのある場所)。`homes` に書いていないホストはここに集まる。
    /// どちらにも書かなければ、そのホストでいちばん多い宛先アドレスから引く
    pub home: Option<HomeConfig>,
    /// ホストごとの場所。キーはホスト名 (`[geoip.homes] web1 = { lat = …, lon = … }`)
    pub homes: BTreeMap<String, HomeConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HomeConfig {
    /// 緯度 (北が正)
    pub lat: f64,
    /// 経度 (東が正)
    pub lon: f64,
    /// 地図に出す名前
    pub label: Option<String>,
}

/// 画面と API を配るサーバー (`hell-mon serve`)
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Server {
    /// 待ち受けるアドレス。1 つなら文字列、いくつもあるなら配列で書く
    /// (`["127.0.0.1:8317", "https://100.64.0.1:8317"]`)。先頭に `https://` を付けたものは
    /// HTTPS で待ち受ける (`[server.tls]` が要る)。付けないか `http://` なら HTTP。
    /// 既定はこのマシンの中からだけ届く 127.0.0.1。
    /// ほかのアドレスで待ち受けるには、トークンを 1 つは作っておく (`hell-mon token add`)
    #[serde(deserialize_with = "one_or_many")]
    pub listen: Vec<Listen>,
    /// アドレスの代わりに名前で開くとき、その名前 (`mac.example.ts.net` など)。
    /// アドレスそのものと localhost は書かなくても通る
    pub allowed_hosts: Vec<String>,
    /// API のトークン (のハッシュ) を置くファイル。書かなければデータベースと同じフォルダの
    /// `tokens`。先頭の `~/` はホームに置き換える
    pub token_file: Option<PathBuf>,
    /// HTTPS の証明書と秘密鍵。`listen` に `https://` のアドレスがあるときに要る
    pub tls: Option<Tls>,
}

/// HTTPS の証明書と秘密鍵 (PEM)。先頭の `~/` はホームに置き換える
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// 証明書。中間の証明書があれば、続けて同じファイルに入れる
    pub cert: PathBuf,
    /// 秘密鍵。持ち主だけが読めるようにしておく (chmod 600)
    pub key: PathBuf,
}

/// 待ち受けるアドレスと、HTTP か HTTPS か
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listen {
    pub addr: SocketAddr,
    pub tls: bool,
}

impl Listen {
    pub fn scheme(&self) -> &'static str {
        if self.tls {
            "https"
        } else {
            "http"
        }
    }
}

impl std::fmt::Display for Listen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}://{}", self.scheme(), self.addr)
    }
}

impl std::str::FromStr for Listen {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (tls, rest) = match text.split_once("://") {
            Some(("https", rest)) => (true, rest),
            Some(("http", rest)) => (false, rest),
            Some(_) => return Err(format!("{text}: 先頭は http:// か https://")),
            None => (false, text),
        };
        let addr = rest.trim_end_matches('/').parse().map_err(|_| {
            format!(
                "{text}: 127.0.0.1:8317 か https://127.0.0.1:8317 のように、アドレスとポートで書く"
            )
        })?;
        Ok(Listen { addr, tls })
    }
}

impl<'de> Deserialize<'de> for Listen {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        String::deserialize(de)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl Default for Server {
    fn default() -> Self {
        Server {
            listen: vec![Listen {
                addr: SocketAddr::from(([127, 0, 0, 1], 8317)),
                tls: false,
            }],
            allowed_hosts: Vec::new(),
            token_file: None,
            tls: None,
        }
    }
}

/// `listen` を、1 つの文字列でも配列でも読む。空の配列は断る
fn one_or_many<'de, D>(de: D) -> Result<Vec<Listen>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    let texts = match OneOrMany::deserialize(de) {
        Ok(OneOrMany::One(text)) => vec![text],
        Ok(OneOrMany::Many(texts)) => texts,
        Err(_) => {
            return Err(serde::de::Error::custom(
                "listen は \"127.0.0.1:8317\" のような文字列か、その配列で書く",
            ))
        }
    };
    if texts.is_empty() {
        return Err(serde::de::Error::custom(
            "listen が空。待ち受けるアドレスを 1 つは書く",
        ));
    }
    texts
        .iter()
        .map(|t| t.parse().map_err(serde::de::Error::custom))
        .collect()
}

/// 1 つのログの置き場と、その読み方
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pipeline {
    /// `LogEvent::source` に入る名前。チェックポイントのキーにもなるので、あとから変えない
    pub name: String,
    /// ログを出したホスト名 (行の外枠にホスト名は無い)。`per_host` のときは書かない
    pub host: Option<String>,
    /// `<root>/YYYY/MM/DD/<プログラム名>.log` の `<root>`
    pub root: PathBuf,
    /// true なら、`<root>/<ホスト名>/YYYY/MM/DD/<プログラム名>.log` のようにホストごとに分けた
    /// 置き場として読み、ホスト名はフォルダの名前から取る (hell-mon の受け口が書く形)。
    /// ホストが増えても設定を書き足さなくてよい
    #[serde(default)]
    pub per_host: bool,
    /// このフォルダのログの形式 (パーサーの id。`fortigate` など)。書くと、ファイル名に関わらず
    /// すべての `*.log` をこの形式で読む。書かなければ、プログラム名に合うパーサーが読む
    #[serde(default)]
    pub format: Option<String>,
}

impl Config {
    /// ログが届いているかの見張り。`max_silent_minutes = 0` なら見ない
    pub fn arrival_watch(&self) -> Option<ArrivalWatch> {
        (self.arrival.max_silent_minutes > 0).then(|| ArrivalWatch {
            max_silent_minutes: self.arrival.max_silent_minutes,
            ignore_hosts: self.arrival.ignore_hosts.clone(),
        })
    }

    /// 毎日の監査の見張り。`[audit]` が無ければ見ない
    pub fn audit_watch(&self) -> Option<AuditWatch> {
        self.audit.as_ref().map(|a| AuditWatch {
            last_run: a.last_run.clone(),
            max_age_hours: a.max_age_hours,
        })
    }

    /// 監査の結果。`[audit] out` が無ければ見せない
    pub fn audit_reports(&self) -> Option<AuditReports> {
        let audit = self.audit.as_ref()?;
        Some(AuditReports {
            out: audit.out.clone()?,
            readers: audit.readers.clone(),
        })
    }

    /// 設定ファイルの場所を決める。`--config` があればそれ。無ければ、いまのフォルダの
    /// `config.toml`、それも無ければ既定の置き場所 ([`Config::default_path`])。そこにも無く、
    /// `/etc/hell-mon/config.toml` があれば (Linux でサービスとして入れたとき) それ
    pub fn locate(given: Option<PathBuf>) -> PathBuf {
        let local = PathBuf::from("config.toml");
        match given {
            Some(path) => path,
            None if local.exists() => local,
            None => {
                let user = Self::default_path();
                let system = PathBuf::from(SYSTEM_CONFIG);
                if !user.exists() && cfg!(not(target_os = "macos")) && system.exists() {
                    system
                } else {
                    user
                }
            }
        }
    }

    /// 既定の置き場所。Mac では `~/Library/Application Support/hell-mon/config.toml`、
    /// ほかでは `$XDG_CONFIG_HOME/hell-mon/config.toml` (無ければ `~/.config/hell-mon/config.toml`)
    pub fn default_path() -> PathBuf {
        if cfg!(target_os = "macos") {
            return expand_home(Path::new(
                "~/Library/Application Support/hell-mon/config.toml",
            ));
        }
        let xdg = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            // XDG の決まりでは、絶対パスでないものは無いものとして扱う
            .filter(|p| p.is_absolute());
        xdg.unwrap_or_else(|| expand_home(Path::new("~/.config")))
            .join("hell-mon")
            .join("config.toml")
    }

    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("設定ファイル {} を読めない", path.display()))?;
        Self::parse(&text).with_context(|| format!("設定ファイル {}", path.display()))
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut config: Config = toml::from_str(text)?;
        config.database = expand_home(&config.database);
        if let Some(path) = &mut config.server.token_file {
            *path = expand_home(path);
        }
        if let Some(tls) = &mut config.server.tls {
            tls.cert = expand_home(&tls.cert);
            tls.key = expand_home(&tls.key);
        }
        let geoip = &mut config.geoip;
        for path in [&mut geoip.database, &mut geoip.asn_database]
            .into_iter()
            .flatten()
        {
            *path = expand_home(path);
        }
        if geoip.asn_database.is_none() {
            // 取得のスクリプトが置く場所。前からある設定のままでも、ファイルを置けば使える
            let beside = geoip.database.as_ref();
            geoip.asn_database = beside.map(|p| p.with_file_name("dbip-asn-lite.mmdb"));
        }
        let homes = config.geoip.home.iter().map(|h| ("home".to_owned(), h));
        let homes = homes.chain(
            config
                .geoip
                .homes
                .iter()
                .map(|(host, h)| (format!("homes の {host}"), h)),
        );
        for (name, home) in homes {
            if !(-90.0..=90.0).contains(&home.lat) || !(-180.0..=180.0).contains(&home.lon) {
                bail!("[geoip] {name} の lat は -90 から 90、lon は -180 から 180");
            }
        }
        if !crate::mcp::MAX_OUTPUT_CHARS_RANGE.contains(&config.mcp.max_output_chars) {
            bail!("[mcp] max_output_chars は 10000 から 1000000");
        }
        let blocks = &config.blocks;
        if [blocks.webscan_hours, blocks.portscan_hours]
            .iter()
            .any(|hours| !HOURS_RANGE.contains(hours))
        {
            bail!("[blocks] webscan_hours と portscan_hours は 1 から 720");
        }
        let vt = &config.virustotal;
        if !(1..=90).contains(&vt.cache_days)
            || vt.requests_per_minute < 1
            || vt.requests_per_day < 1
            || !(0..=200).contains(&vt.auto_top)
        {
            bail!(
                "[virustotal] cache_days は 1 から 90、requests_per_minute と requests_per_day は \
                 1 以上、auto_top は 0 から 200"
            );
        }
        if let Some(receive) = &config.receive {
            if let Some(open) = receive
                .listen
                .iter()
                .find(|l| !l.tls && !l.addr.ip().is_loopback())
            {
                bail!("[receive] listen の {open} は平文。このマシンの外から届くアドレスには https:// を付ける");
            }
            if !(1..=3650).contains(&receive.retention_days) {
                bail!("[receive] retention_days は 1 から 3650");
            }
        }
        if let Some(audit) = &mut config.audit {
            audit.last_run = expand_home(&audit.last_run);
            audit.out = audit.out.as_deref().map(expand_home);
            if !(1..=8760).contains(&audit.max_age_hours) {
                bail!("[audit] max_age_hours は 1 から 8760");
            }
            if !audit.readers.iter().all(|name| valid_name(name)) {
                bail!("[audit] readers にはユーザー名を書く (英小文字、数字、- と _)");
            }
            if !audit.readers.is_empty() && audit.out.is_none() {
                bail!("[audit] readers は out と一緒に書く。out が無ければ、見せる結果が無い");
            }
        }
        if !MINUTES_RANGE.contains(&config.arrival.max_silent_minutes) {
            bail!("[arrival] max_silent_minutes は 0 から 43200 (0 なら見張らない)");
        }
        if let Some(manual) = &mut config.manual_block {
            manual.key = expand_home(&manual.key);
            manual.known_hosts = expand_home(&manual.known_hosts);
            manual.check()?;
        }
        for p in &mut config.pipelines {
            p.root = expand_home(&p.root);
        }
        if let Some(dir) = &mut config.formats.dir {
            *dir = expand_home(dir);
        }
        if config.pipelines.is_empty() {
            bail!("[[pipeline]] が 1 つも無い");
        }
        if let Some(p) = config
            .pipelines
            .iter()
            .find(|p| p.per_host && p.host.is_some())
        {
            bail!(
                "pipeline {} : per_host = true のときは host を書かない (ホスト名はフォルダの名前から取る)",
                p.name
            );
        }
        let mut names: Vec<_> = config.pipelines.iter().map(|p| p.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) || names.contains(&"") {
            bail!("pipeline の name は空でなく、重ならないこと");
        }
        Ok(config)
    }
}

impl Config {
    /// トークンのファイルの場所
    pub fn token_file(&self) -> PathBuf {
        match &self.server.token_file {
            Some(path) => path.clone(),
            None => self.database.with_file_name("tokens"),
        }
    }
}

impl Config {
    /// 報告のデータベースの場所。ログのデータベースとは別のフォルダ
    pub fn receive_database(&self) -> PathBuf {
        self.database.with_file_name("receive").join("receive.db")
    }

    /// 証明書と秘密鍵の場所。`[server.tls]` に書いていなければ、データベースと同じフォルダの
    /// `tls/cert.pem` と `tls/key.pem` (`hell-mon tls generate` が書く先)
    pub fn tls_files(&self) -> crate::tls::TlsFiles {
        match &self.server.tls {
            Some(tls) => crate::tls::TlsFiles {
                cert: tls.cert.clone(),
                key: tls.key.clone(),
            },
            None => crate::tls::TlsFiles {
                cert: self.database.with_file_name("tls").join("cert.pem"),
                key: self.database.with_file_name("tls").join("key.pem"),
            },
        }
    }
}

/// Linux でサービスとして入れたとき (ansible の install.yml) の設定ファイル
const SYSTEM_CONFIG: &str = "/etc/hell-mon/config.toml";

fn expand_home(path: &Path) -> PathBuf {
    match (path.strip_prefix("~"), std::env::var_os("HOME")) {
        (Ok(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => path.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_block_refuses_what_ssh_would_read_differently() {
        let parse = |key: &str, address: &str, more: &str| {
            Config::parse(&format!(
                "database = \"x.db\"\n[[pipeline]]\nname = \"a\"\nhost = \"h\"\nroot = \"/x\"\n\
                 [manual_block]\nkey = '{key}'\nknown_hosts = \"/etc/known\"\n\
                 [manual_block.hosts.web1]\naddress = '{address}'\n{more}"
            ))
        };
        let config = parse("/Application Support/key", "100.64.0.7", "").unwrap();
        let host = &config.manual_block.unwrap().hosts["web1"];
        assert_eq!((host.port, host.user.as_str()), (22, "hell-block"));
        assert!(parse("~/key", "server.example", "port = 2222").is_ok());
        assert!(parse("/k", "2a00:1::1", "").is_ok());
        for key in ["key", "", "/a\"b", "/%d", "/$HOME", "/a\\b"] {
            assert!(parse(key, "server.example", "").is_err(), "{key}");
        }
        for address in [
            "",
            "-oProxyCommand=id",
            "root@server",
            "a b",
            "server;id",
            "ssh://x",
        ] {
            assert!(parse("/k", address, "").is_err(), "{address}");
        }
        for more in [
            "user = \"-l\"",
            "user = \"a b\"",
            "port = 0",
            "command = \"id\"",
        ] {
            assert!(parse("/k", "server.example", more).is_err(), "{more}");
        }
        let none = "database = \"x.db\"\n[[pipeline]]\nname = \"a\"\nhost = \"h\"\nroot = \"/x\"\n\
                    [manual_block]\nkey = \"/k\"\nknown_hosts = \"/h\"\nhosts = {}\n";
        assert!(Config::parse(none).is_err());
    }

    #[test]
    fn locate_prefers_the_given_path() {
        let given = PathBuf::from("/etc/hell-mon/other.toml");
        assert_eq!(Config::locate(Some(given.clone())), given);
        // 既定の置き場所は、~ を置き換えた絶対パスの config.toml
        let default = Config::default_path();
        assert!(default.ends_with("hell-mon/config.toml"));
        assert!(!default.starts_with("~"));
    }

    #[test]
    fn sshd_trusted_networks() {
        let base = "database = '/d.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n";
        assert!(Config::parse(base).unwrap().sshd.trusted_networks.is_none());
        let c = Config::parse(&format!(
            "{base}[sshd]\ntrusted_networks = ['100.64.0.0/10', 'fd7a:115c:a1e0::/48']\n"
        ))
        .unwrap();
        assert_eq!(c.sshd.trusted_networks.unwrap().len(), 2);
        assert!(Config::parse(&format!(
            "{base}[sshd]\ntrusted_networks = ['100.64.0.1']\n"
        ))
        .is_err());
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config.example.toml");
        let config = Config::parse(text).unwrap();
        assert_eq!(config.pipelines.len(), 1);
        assert_eq!(config.pipelines[0].name, "web1");
        assert!(!config.database.starts_with("~"));
        assert_eq!(config.server.listen.len(), 1);
        assert!(config.server.listen[0].addr.ip().is_loopback());
        assert!(!config.server.listen[0].tls && config.server.tls.is_none());
        assert_eq!(
            config.token_file(),
            config.database.parent().unwrap().join("tokens")
        );
    }

    #[test]
    fn arrival_is_watched_unless_turned_off() {
        let base = "database = 'a.db'\n[[pipeline]]\nname = 'x'\nroot = '/tmp'\n";
        let watch = Config::parse(base).unwrap().arrival_watch().unwrap();
        assert_eq!(watch.max_silent_minutes, 30);
        assert!(watch.ignore_hosts.is_empty());
        let with = |text: &str| Config::parse(&format!("{base}[arrival]\n{text}\n"));
        let set = with("max_silent_minutes = 120\nignore_hosts = ['old1']")
            .unwrap()
            .arrival_watch()
            .unwrap();
        assert_eq!(set.max_silent_minutes, 120);
        assert_eq!(set.ignore_hosts, ["old1"]);
        let off = with("max_silent_minutes = 0").unwrap();
        assert!(off.arrival_watch().is_none());
        assert!(with("max_silent_minutes = 43200").is_ok());
        assert!(with("max_silent_minutes = 43201").is_err());
        assert!(with("max_minutes = 5").is_err());
    }

    #[test]
    fn audit_watch_needs_a_path_and_a_sane_age() {
        let base = "database = '/d.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n";
        assert!(Config::parse(base).unwrap().audit_watch().is_none());
        let with = |text: &str| Config::parse(&format!("{base}[audit]\n{text}\n"));
        let watch = with("last_run = '~/a/last-run.json'")
            .unwrap()
            .audit_watch()
            .unwrap();
        assert!(watch.last_run.is_absolute() && watch.last_run.ends_with("a/last-run.json"));
        assert_eq!(watch.max_age_hours, 36);
        // 結果は、場所を書いたときだけ見せる
        let reports = |text: &str| with(text).unwrap().audit_reports();
        assert!(reports("last_run = '/a'").is_none());
        let out = reports("last_run = '/a'\nout = '~/a/out'").unwrap().out;
        assert!(out.is_absolute() && out.ends_with("a/out"));
        // 読める人は、書かなければ管理者だけ
        let readers = |text: &str| {
            reports(&format!("last_run = '/a'\nout = '/o'\n{text}"))
                .unwrap()
                .readers
        };
        assert!(readers("").is_empty());
        assert_eq!(readers("readers = ['guest', 'ops-1']"), ["guest", "ops-1"]);
        for bad in [
            "",
            "last_run = '/a'\nmax_age_hours = 0",
            "last_run = '/a'\nmax_age = 1",
            // ユーザー名になれない文字と、見せるものが無いときの指定は、書き間違い
            "last_run = '/a'\nout = '/o'\nreaders = ['*']",
            "last_run = '/a'\nout = '/o'\nreaders = ['Guest']",
            "last_run = '/a'\nout = '/o'\nreaders = 'guest'",
            "last_run = '/a'\nreaders = ['guest']",
        ] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn listen_takes_one_address_or_a_list() {
        let base = "database = '/d/a.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n[server]\n";
        let one = Config::parse(&format!("{base}listen = '100.64.0.1:8317'\n")).unwrap();
        assert_eq!(one.server.listen.len(), 1);
        assert_eq!(one.server.listen[0].to_string(), "http://100.64.0.1:8317");
        let many = Config::parse(&format!(
            "{base}listen = ['127.0.0.1:8317', 'http://[::1]:8317', 'https://0.0.0.0:9000/']\n"
        ))
        .unwrap();
        let shown: Vec<_> = many.server.listen.iter().map(Listen::to_string).collect();
        assert_eq!(
            shown,
            [
                "http://127.0.0.1:8317",
                "http://[::1]:8317",
                "https://0.0.0.0:9000"
            ]
        );
        // 書いていなければ、証明書と鍵はデータベースと同じフォルダの tls に置く
        assert_eq!(many.tls_files().key, PathBuf::from("/d/tls/key.pem"));
        assert!(Config::parse(&format!("{base}listen = []\n")).is_err());
        assert!(Config::parse(&format!("{base}listen = '100.64.0.1'\n")).is_err());
        assert!(Config::parse(&format!("{base}listen = 'ftp://100.64.0.1:21'\n")).is_err());

        let tls = Config::parse(&format!(
            "{base}listen = 'https://100.64.0.1:8317'\n[server.tls]\ncert = '/c/cert.pem'\nkey = '~/key.pem'\n"
        ))
        .unwrap();
        assert_eq!(tls.tls_files().cert, PathBuf::from("/c/cert.pem"));
        assert!(!tls.tls_files().key.starts_with("~"));
    }

    #[test]
    fn rejects_duplicate_names_and_unknown_keys() {
        let dup = "database = 'a.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n[[pipeline]]\nname = 'x'\nroot = '/b'\n";
        assert!(Config::parse(dup).is_err());
        assert!(Config::parse(
            "database = 'a.db'\ntypo = 1\n[[pipeline]]\nname = 'x'\nroot = '/a'\n"
        )
        .is_err());
        assert!(Config::parse("database = 'a.db'\n").is_err());
    }

    #[test]
    fn asn_database_defaults_to_the_same_folder() {
        let base = "database = 'a.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n";
        let asn = |geoip: &str| {
            let config = Config::parse(&format!("{base}[geoip]\n{geoip}")).unwrap();
            config.geoip.asn_database
        };
        // 取得のスクリプトが置く名前。設定を書き換えなくても、ファイルがあれば使える
        assert_eq!(
            asn("database = '/geo/dbip-city-lite.mmdb'"),
            Some(PathBuf::from("/geo/dbip-asn-lite.mmdb"))
        );
        assert_eq!(
            asn("database = '/geo/city.mmdb'\nasn_database = '/other/asn.mmdb'"),
            Some(PathBuf::from("/other/asn.mmdb"))
        );
        assert_eq!(
            asn("asn_database = '/other/asn.mmdb'"),
            Some(PathBuf::from("/other/asn.mmdb"))
        );
        assert_eq!(asn(""), None);
        let home = asn("asn_database = '~/asn.mmdb'").unwrap();
        assert!(!home.starts_with("~"), "{home:?}");
    }

    #[test]
    fn geoip_section() {
        let base = "database = 'a.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n";
        let config = Config::parse(&format!(
            "{base}[geoip]\ndatabase = '/g.mmdb'\nhome = {{ lat = 35.7, lon = 139.7, label = 'helium' }}\n"
        ))
        .unwrap();
        assert_eq!(config.geoip.database.unwrap(), PathBuf::from("/g.mmdb"));
        assert_eq!(config.geoip.home.unwrap().label.as_deref(), Some("helium"));
        assert!(Config::parse(base).unwrap().geoip.database.is_none());
        assert_eq!(Config::parse(base).unwrap().mcp.max_output_chars, 50_000);
        let mcp = |n: u32| Config::parse(&format!("{base}[mcp]\nmax_output_chars = {n}\n"));
        assert_eq!(mcp(200_000).unwrap().mcp.max_output_chars, 200_000);
        assert!(mcp(500).is_err());
        assert_eq!(
            Config::parse(base).unwrap().blocks.hours(),
            BlockHours::default()
        );
        let blocks = |n: u32| Config::parse(&format!("{base}[blocks]\nwebscan_hours = {n}\n"));
        let hours = blocks(72).unwrap().blocks.hours();
        assert_eq!((hours.webscan, hours.portscan), (72, 24));
        assert!(blocks(0).is_err() && blocks(721).is_err());
        let vt = Config::parse(&format!(
            "{base}[virustotal]\napi_key = 'vt-secret-key-123'\ncache_days = 3\n"
        ))
        .unwrap();
        assert_eq!(vt.virustotal.cache_days, 3);
        assert_eq!(vt.virustotal.requests_per_day, 500);
        // 設定を丸ごと表示しても、API キーは出ない
        assert!(!format!("{vt:?}").contains("vt-secret-key-123"));
        assert!(Config::parse(base).unwrap().virustotal.api_key.is_none());
        assert!(Config::parse(&format!("{base}[virustotal]\ncache_days = 0\n")).is_err());
        assert!(Config::parse(&format!(
            "{base}[geoip]\nhome = {{ lat = 135.0, lon = 0.0 }}\n"
        ))
        .is_err());
        let homes = Config::parse(&format!(
            "{base}[geoip.homes]\nweb1 = {{ lat = 50.1, lon = 8.7, label = 'Frankfurt' }}\n"
        ))
        .unwrap();
        assert_eq!(homes.geoip.homes["web1"].lon, 8.7);
        assert!(Config::parse(&format!(
            "{base}[geoip.homes]\nweb1 = {{ lat = 0.0, lon = 200.0 }}\n"
        ))
        .is_err());
    }

    #[test]
    fn per_host_pipeline() {
        let config = Config::parse(
            "database = 'a.db'\n[[pipeline]]\nname = 'sources'\nroot = '/var/log/hell-mon-sources'\nper_host = true\n",
        )
        .unwrap();
        assert!(config.pipelines[0].per_host);
        assert!(Config::parse(
            "database = 'a.db'\n[[pipeline]]\nname = 's'\nroot = '/a'\nper_host = true\nhost = 'x'\n",
        )
        .is_err());
    }
}
