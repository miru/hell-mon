//! 設定ファイル (`config.toml`)。例はリポジトリの `config.example.toml`。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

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
    pub virustotal: VirusTotal,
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

/// 送信元アドレスから国と都市を引くためのデータベース (地図に使う)
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct GeoIp {
    /// MaxMind DB 形式 (`.mmdb`) の City データベース。GeoLite2 City か DB-IP City Lite。
    /// 書かなければ地図は出ない。先頭の `~/` はホームに置き換える
    pub database: Option<PathBuf>,
    /// 地図で線が集まる先 (サーバーのある場所)。書かなければ、いちばん多い宛先アドレスから引く
    pub home: Option<HomeConfig>,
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
    /// (`["127.0.0.1:8317", "100.64.0.1:8317"]`)。既定はこのマシンの中からだけ届く 127.0.0.1。
    /// ほかのアドレスで待ち受けるには、トークンを 1 つは作っておく (`hell-mon token add`)
    #[serde(deserialize_with = "one_or_many")]
    pub listen: Vec<SocketAddr>,
    /// アドレスの代わりに名前で開くとき、その名前 (`mac.example.ts.net` など)。
    /// アドレスそのものと localhost は書かなくても通る
    pub allowed_hosts: Vec<String>,
    /// API のトークン (のハッシュ) を置くファイル。書かなければデータベースと同じフォルダの
    /// `tokens`。先頭の `~/` はホームに置き換える
    pub token_file: Option<PathBuf>,
}

impl Default for Server {
    fn default() -> Self {
        Server {
            listen: vec![SocketAddr::from(([127, 0, 0, 1], 8317))],
            allowed_hosts: Vec::new(),
            token_file: None,
        }
    }
}

/// `listen` を、1 つの文字列でも配列でも読む。空の配列は断る
fn one_or_many<'de, D>(de: D) -> Result<Vec<SocketAddr>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(SocketAddr),
        Many(Vec<SocketAddr>),
    }
    match OneOrMany::deserialize(de) {
        Ok(OneOrMany::One(addr)) => Ok(vec![addr]),
        Ok(OneOrMany::Many(addrs)) if !addrs.is_empty() => Ok(addrs),
        Ok(OneOrMany::Many(_)) => Err(serde::de::Error::custom(
            "listen が空。待ち受けるアドレスを 1 つは書く",
        )),
        Err(_) => Err(serde::de::Error::custom(
            "listen は \"127.0.0.1:8317\" のようなアドレスとポートか、その配列で書く",
        )),
    }
}

/// 1 つのログの置き場と、その読み方
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pipeline {
    /// `LogEvent::source` に入る名前。チェックポイントのキーにもなるので、あとから変えない
    pub name: String,
    /// ログを出したホスト名 (行の外枠にホスト名は無い)
    pub host: Option<String>,
    /// `<root>/YYYY/MM/DD/<プログラム名>.log` の `<root>`
    pub root: PathBuf,
}

impl Config {
    /// 設定ファイルの場所を決める。`--config` があればそれ。無ければ、いまのフォルダの
    /// `config.toml`、それも無ければ既定の置き場所 ([`Config::default_path`])
    pub fn locate(given: Option<PathBuf>) -> PathBuf {
        let local = PathBuf::from("config.toml");
        match given {
            Some(path) => path,
            None if local.exists() => local,
            None => Self::default_path(),
        }
    }

    /// 既定の置き場所。Mac では `~/Library/Application Support/hell-mon/config.toml`、
    /// ほかでは `~/.config/hell-mon/config.toml`。`tools/install.sh` はここに置く
    pub fn default_path() -> PathBuf {
        let dir = if cfg!(target_os = "macos") {
            "~/Library/Application Support/hell-mon"
        } else {
            "~/.config/hell-mon"
        };
        expand_home(Path::new(dir)).join("config.toml")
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
        if let Some(path) = &mut config.geoip.database {
            *path = expand_home(path);
        }
        if let Some(home) = &config.geoip.home {
            if !(-90.0..=90.0).contains(&home.lat) || !(-180.0..=180.0).contains(&home.lon) {
                bail!("[geoip] home の lat は -90 から 90、lon は -180 から 180");
            }
        }
        if !crate::mcp::MAX_OUTPUT_CHARS_RANGE.contains(&config.mcp.max_output_chars) {
            bail!("[mcp] max_output_chars は 10000 から 1000000");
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
        for p in &mut config.pipelines {
            p.root = expand_home(&p.root);
        }
        if config.pipelines.is_empty() {
            bail!("[[pipeline]] が 1 つも無い");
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
    fn locate_prefers_the_given_path() {
        let given = PathBuf::from("/etc/hell-mon/other.toml");
        assert_eq!(Config::locate(Some(given.clone())), given);
        // 既定の置き場所は、~ を置き換えた絶対パスの config.toml
        let default = Config::default_path();
        assert!(default.ends_with("hell-mon/config.toml"));
        assert!(!default.starts_with("~"));
    }

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config.example.toml");
        let config = Config::parse(text).unwrap();
        assert_eq!(config.pipelines.len(), 1);
        assert_eq!(config.pipelines[0].name, "helium");
        assert!(!config.database.starts_with("~"));
        assert_eq!(config.server.listen.len(), 1);
        assert!(config.server.listen[0].ip().is_loopback());
        assert_eq!(
            config.token_file(),
            config.database.parent().unwrap().join("tokens")
        );
    }

    #[test]
    fn listen_takes_one_address_or_a_list() {
        let base = "database = 'a.db'\n[[pipeline]]\nname = 'x'\nroot = '/a'\n[server]\n";
        let one = Config::parse(&format!("{base}listen = '100.64.0.1:8317'\n")).unwrap();
        assert_eq!(one.server.listen, ["100.64.0.1:8317".parse().unwrap()]);
        let many = Config::parse(&format!(
            "{base}listen = ['127.0.0.1:8317', '[::1]:8317', '0.0.0.0:9000']\n"
        ))
        .unwrap();
        assert_eq!(many.server.listen.len(), 3);
        assert_eq!(many.server.listen[2].port(), 9000);
        assert!(Config::parse(&format!("{base}listen = []\n")).is_err());
        assert!(Config::parse(&format!("{base}listen = '100.64.0.1'\n")).is_err());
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
    }
}
