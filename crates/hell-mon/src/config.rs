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
}
