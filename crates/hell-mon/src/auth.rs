//! API のトークン認証。REST API と、これから作る MCP が同じ仕組みを使う。
//!
//! トークンは `hell-mon token add <名前>` で作る。作ったときに 1 回だけ表示し、ファイルには
//! SHA-256 のハッシュだけを残す (ファイルを読まれても、トークンそのものは分からない)。
//! トークンは 256 ビットの乱数なので、総当たりを遅くするための重いハッシュは要らない。
//!
//! 画面はトークンを 1 回入力してもらい、代わりにセッションのクッキーを受け取る。クッキーは
//! このプロセスのメモリにだけ覚えているので、`serve` を再起動したら入力し直す。

use std::collections::HashMap;
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::sync::Mutex;

use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

type Hash = [u8; 32];

/// トークンの先頭。ログや設定に紛れても何のトークンか分かるようにする
pub const TOKEN_PREFIX: &str = "hellmon_";
/// 画面のセッションのクッキーの名前
pub const SESSION_COOKIE: &str = "hell_mon_session";
/// 画面のセッションが切れるまで (30 日)
pub const SESSION_SECONDS: i64 = 30 * 86400;
const MAX_SESSIONS: usize = 1000;

/// 名前のついたトークン (のハッシュ)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenEntry {
    pub name: String,
    hash: Hash,
}

/// トークンのファイル。1 行に `名前 sha256:<16 進数>`。`#` で始まる行と空行は読み飛ばす
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenFile {
    pub entries: Vec<TokenEntry>,
}

impl TokenFile {
    /// 読む。ファイルが無ければ空 (トークンが 1 つも無い)
    pub fn load(path: &Path) -> Result<Self> {
        match std::fs::read_to_string(path) {
            Ok(text) => {
                Self::parse(&text).with_context(|| format!("トークンのファイル {}", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => {
                Err(e).with_context(|| format!("トークンのファイル {} を読めない", path.display()))
            }
        }
    }

    pub fn parse(text: &str) -> Result<Self> {
        let mut entries: Vec<TokenEntry> = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let entry = line
                .split_once(' ')
                .and_then(|(name, hash)| {
                    let hash = decode_hex(hash.trim().strip_prefix("sha256:")?)?;
                    valid_name(name).then(|| TokenEntry {
                        name: name.to_owned(),
                        hash,
                    })
                })
                .with_context(|| format!("{} 行目を読めない", n + 1))?;
            if entries.iter().any(|e| e.name == entry.name) {
                bail!("{} 行目: 名前 {} が重なっている", n + 1, entry.name);
            }
            entries.push(entry);
        }
        Ok(TokenFile { entries })
    }

    /// 新しいトークンを作って足し、トークンそのものを返す (ここでしか手に入らない)
    pub fn add(&mut self, name: &str) -> Result<String> {
        if !valid_name(name) {
            bail!("名前に使えるのは英小文字、数字、- と _ (64 文字まで)");
        }
        if self.entries.iter().any(|e| e.name == name) {
            bail!("名前 {name} のトークンはもうある。先に remove するか、別の名前にする");
        }
        let token = generate_token()?;
        self.entries.push(TokenEntry {
            name: name.to_owned(),
            hash: sha256(token.as_bytes()),
        });
        Ok(token)
    }

    /// 消す。その名前が無ければ false
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.entries.len();
        self.entries.retain(|e| e.name != name);
        self.entries.len() != before
    }

    /// 持ち主だけが読める形で書く。別の名前で書いてから置き換えるので、途中で止まっても壊れない
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("{} を作れない", dir.display()))?;
        }
        let mut text = String::from(
            "# hell-mon の API トークン (SHA-256 のハッシュ)。`hell-mon token` で書き換える\n",
        );
        for e in &self.entries {
            let _ = writeln!(text, "{} sha256:{}", e.name, encode_hex(&e.hash));
        }
        let tmp = path.with_extension("tmp");
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&tmp)
            .with_context(|| format!("{} に書けない", tmp.display()))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        std::fs::rename(&tmp, path).with_context(|| format!("{} に書けない", path.display()))?;
        Ok(())
    }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// 認証の入口。トークンが 1 つも無ければ、認証なしで動く
#[derive(Debug, Default)]
pub struct Auth {
    tokens: Vec<Hash>,
    /// セッションの id のハッシュと、切れる時刻 (UNIX 時刻の秒)
    sessions: Mutex<HashMap<Hash, i64>>,
}

impl Auth {
    pub fn new(file: &TokenFile) -> Self {
        Auth {
            tokens: file.entries.iter().map(|e| e.hash).collect(),
            sessions: Mutex::default(),
        }
    }

    /// 認証なし (トークンが無い)
    pub fn disabled() -> Self {
        Self::default()
    }

    /// トークンが要るか
    pub fn required(&self) -> bool {
        !self.tokens.is_empty()
    }

    pub fn check_token(&self, token: &str) -> bool {
        let hash = sha256(token.as_bytes());
        // 途中で抜けず全部と比べ、かかる時間から中身が漏れないようにする
        self.tokens
            .iter()
            .fold(false, |found, known| found | constant_time_eq(known, &hash))
    }

    /// トークンが正しければセッションを作り、その id を返す
    pub fn login(&self, token: &str) -> Result<Option<String>> {
        if !self.check_token(token) {
            return Ok(None);
        }
        let id = encode_hex(&random_bytes()?);
        let now = now();
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.retain(|_, expires| *expires > now);
        if sessions.len() >= MAX_SESSIONS {
            // いちばん早く切れるものを捨てる
            if let Some(oldest) = sessions.iter().min_by_key(|(_, e)| **e).map(|(k, _)| *k) {
                sessions.remove(&oldest);
            }
        }
        sessions.insert(sha256(id.as_bytes()), now + SESSION_SECONDS);
        Ok(Some(id))
    }

    pub fn check_session(&self, id: &str) -> bool {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .get(&sha256(id.as_bytes()))
            .is_some_and(|expires| *expires > now())
    }

    pub fn logout(&self, id: &str) {
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions.remove(&sha256(id.as_bytes()));
    }
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

fn random_bytes() -> Result<Hash> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("乱数を取れない: {e}"))?;
    Ok(bytes)
}

fn generate_token() -> Result<String> {
    Ok(format!("{TOKEN_PREFIX}{}", encode_hex(&random_bytes()?)))
}

fn constant_time_eq(a: &Hash, b: &Hash) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn encode_hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn decode_hex(text: &str) -> Option<Hash> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_round_trip_through_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sub/tokens");
        assert_eq!(TokenFile::load(&path).unwrap(), TokenFile::default());

        let mut file = TokenFile::default();
        let script = file.add("script").unwrap();
        let mcp = file.add("mcp").unwrap();
        assert!(script.starts_with(TOKEN_PREFIX) && script.len() == TOKEN_PREFIX.len() + 64);
        assert_ne!(script, mcp);
        assert!(file.add("script").is_err());
        assert!(file.add("Bad Name").is_err());
        file.save(&path).unwrap();

        // ファイルにトークンそのものは残らない
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(!text.contains(&script) && text.contains("script sha256:"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        let mut loaded = TokenFile::load(&path).unwrap();
        assert_eq!(loaded, file);
        let auth = Auth::new(&loaded);
        assert!(auth.required());
        assert!(auth.check_token(&script) && auth.check_token(&mcp));
        assert!(!auth.check_token("") && !auth.check_token(&script[..script.len() - 1]));

        assert!(loaded.remove("script") && !loaded.remove("script"));
        let auth = Auth::new(&loaded);
        assert!(!auth.check_token(&script) && auth.check_token(&mcp));
    }

    #[test]
    fn rejects_broken_files() {
        let hash = "0".repeat(64);
        assert!(TokenFile::parse(&format!("# メモ\n\na sha256:{hash}\n")).is_ok());
        assert!(TokenFile::parse("a sha256:abc\n").is_err());
        assert!(TokenFile::parse(&format!("a {hash}\n")).is_err());
        assert!(TokenFile::parse(&format!("a sha256:{hash}\na sha256:{hash}\n")).is_err());
    }

    #[test]
    fn sessions_start_and_end() {
        let mut file = TokenFile::default();
        let token = file.add("web").unwrap();
        let auth = Auth::new(&file);
        assert_eq!(auth.login("wrong").unwrap(), None);
        let id = auth.login(&token).unwrap().unwrap();
        assert!(auth.check_session(&id));
        assert!(!auth.check_session("") && !auth.check_session(&token));
        auth.logout(&id);
        assert!(!auth.check_session(&id));

        assert!(!Auth::disabled().required());
    }
}
