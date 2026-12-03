//! 設定ファイル (`config.toml`)。例はリポジトリの `config.example.toml`。

use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::Deserialize;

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
    /// 待ち受けるアドレス。既定はこのマシンの中からだけ届く 127.0.0.1。
    /// ほかのアドレスで待ち受けるには、トークンを 1 つは作っておく (`hell-mon token add`)
    pub listen: SocketAddr,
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
            listen: SocketAddr::from(([127, 0, 0, 1], 8317)),
            allowed_hosts: Vec::new(),
            token_file: None,
        }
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
        assert!(config.server.listen.ip().is_loopback());
        assert_eq!(
            config.token_file(),
            config.database.parent().unwrap().join("tokens")
        );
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
        assert!(Config::parse(&format!(
            "{base}[geoip]\nhome = {{ lat = 135.0, lon = 0.0 }}\n"
        ))
        .is_err());
    }
}
