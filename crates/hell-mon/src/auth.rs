//! ユーザーとログイン、API のトークン。画面、REST API、MCP (`/mcp`) が同じ仕組みを使う。
//!
//! - 画面はユーザー名とパスワードでログインし、セッションのクッキーを受け取る。パスワードは
//!   Argon2id のハッシュだけをデータベースに残す。セッションもデータベースに残すので、`serve` を
//!   再起動してもログインしたまま。
//! - API と MCP はトークン (`Authorization: Bearer …`) を使う。トークンはユーザーのもので、
//!   ユーザーを止めるとそのトークンも通らなくなる。トークンは 256 ビットの乱数なので、
//!   ハッシュは SHA-256 で足りる (総当たりを遅くする重いハッシュは要らない)。
//! - 役割は管理者 (admin) と閲覧者 (viewer) の 2 つ。どちらもデータを読める。管理者は
//!   ほかのユーザーを作り、止め、消せる。
//! - ユーザーが 1 人もいなければ、認証なしで動く (このマシンの中からだけ届くとき)。
//!
//! どれもデータベースを毎回引くので、コマンド (`hell-mon user` / `hell-mon token`) で変えたことは
//! 動いている `serve` にもすぐに効く。パスワードとトークン、セッションの id はログに出さない。

use std::fmt::Write as _;
use std::path::Path;
use std::sync::{Arc, OnceLock};

use anyhow::{anyhow, bail, Context, Result};
use argon2::password_hash::phc::PasswordHash;
use argon2::password_hash::{PasswordHasher, PasswordVerifier};
use argon2::Argon2;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::SqlitePool;
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use utoipa::ToSchema;

use crate::attempts::Attempts;

pub type Hash = [u8; 32];

/// トークンの先頭。ログや設定に紛れても何のトークンか分かるようにする
pub const TOKEN_PREFIX: &str = "hellmon_";
/// 画面のセッションのクッキーの名前
pub const SESSION_COOKIE: &str = "hell_mon_session";
/// 画面のセッションが切れるまで (最後に使ってから 30 日)
pub const SESSION_SECONDS: i64 = 30 * 86400;
/// 使い続けていても、ログインからこれだけ経てば切れる (90 日)。盗まれたセッションを
/// いつまでも延ばせないようにする
const MAX_SESSION_SECONDS: i64 = 90 * 86400;
/// パスワードの長さ (文字数) の下限
pub const MIN_PASSWORD_CHARS: usize = 8;
/// 新しく決めるパスワードの長さ (文字数) の上限。画面 (web/src/password.ts) と README と揃える
pub const MAX_PASSWORD_CHARS: usize = 128;
/// ログインで受け取るパスワードの長さ (バイト) の上限。長すぎるものでハッシュに時間を使わせない。
/// 128 文字 × 4 バイトより大きいので、決められるパスワードはすべて入る
const MAX_PASSWORD_BYTES: usize = 1024;
/// 最後に使った時刻を書き直す間隔 (秒)。要求のたびには書かない
const TOUCH_SECONDS: i64 = 60;

/// 役割
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// 管理者。データを読み、ユーザーを管理する
    Admin,
    /// 閲覧者。データを読み、自分のパスワードとトークンを変える
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "admin" => Ok(Role::Admin),
            "viewer" => Ok(Role::Viewer),
            _ => bail!("役割は admin か viewer"),
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// 使う人に見せてよい失敗 (入力の誤り、無いもの、ぶつかるもの)。HTTP では 400 / 404 / 409
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AccountError {
    Invalid(String),
    NotFound(String),
    Conflict(String),
    /// パスワードの計算が混み合っている
    Busy,
}

impl std::fmt::Display for AccountError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccountError::Invalid(m) | AccountError::NotFound(m) | AccountError::Conflict(m) => {
                f.write_str(m)
            }
            AccountError::Busy => f.write_str("混み合っている。少し待ってから試す"),
        }
    }
}

impl std::error::Error for AccountError {}

fn invalid(message: impl Into<String>) -> anyhow::Error {
    AccountError::Invalid(message.into()).into()
}

fn no_user(name: &str) -> anyhow::Error {
    AccountError::NotFound(format!("ユーザー {name} はいない")).into()
}

fn conflict(message: impl Into<String>) -> anyhow::Error {
    AccountError::Conflict(message.into()).into()
}

/// ユーザー (パスワードのハッシュは含まない)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct UserInfo {
    pub name: String,
    pub role: Role,
    /// 止めてある。ログインもトークンも通らない
    pub disabled: bool,
    /// パスワードがある (無ければ画面からはログインできない)
    pub has_password: bool,
    /// 作った時刻 (UNIX 時刻の秒)
    pub created_at: i64,
    /// 最後にログインした時刻 (UNIX 時刻の秒)
    pub last_login_at: Option<i64>,
    /// トークンの数
    pub tokens: i64,
    /// 切れていないセッションの数 (ログインしている端末)
    pub sessions: i64,
}

/// トークン (トークンそのものは含まない。作ったときにしか見られない)
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct TokenInfo {
    pub id: i64,
    /// 持ち主のユーザー名
    pub user: String,
    /// 何に使うトークンか分かる名前
    pub name: String,
    /// 作った時刻 (UNIX 時刻の秒)
    pub created_at: i64,
    /// 最後に使った時刻 (UNIX 時刻の秒。1 分ごとにしか書き直さない)
    pub last_used_at: Option<i64>,
}

/// 作ったばかりのトークン。`token` はこのときにしか手に入らない
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct NewToken {
    pub id: i64,
    pub user: String,
    pub name: String,
    pub token: String,
}

/// 認証を通った相手
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    pub user_id: i64,
    pub name: String,
    pub role: Role,
    pub via: Via,
}

/// 何で認証を通ったか
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Via {
    /// 画面のセッション (id の SHA-256)
    Session(Hash),
    /// API のトークン (api_tokens.id)
    Token(i64),
}

impl Principal {
    /// 画面にログインした管理者か。トークンは、管理者のものでも違う
    pub fn is_admin_on_screen(&self) -> bool {
        self.is_admin() && matches!(self.via, Via::Session(_))
    }

    pub fn is_admin(&self) -> bool {
        self.role == Role::Admin
    }
}

/// トークンのファイルを取り込んだ結果
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Imported {
    /// 持ち主にしたユーザー
    pub user: String,
    /// 持ち主のユーザーを、このために作った (パスワードはまだ無い)
    pub created_user: bool,
    /// 取り込んだトークンの名前
    pub tokens: Vec<String>,
    /// 取り込んだあと、元のファイルを置いた場所
    pub moved_to: Option<std::path::PathBuf>,
}

/// 認証の入口
#[derive(Debug)]
pub struct Auth {
    pool: SqlitePool,
    /// パスワードのハッシュを同時に計算する数。1 つで 19 MiB ほど使う
    hashing: Arc<Semaphore>,
    /// 計算しているものと待っているものの数。これを超えたら、待たせずに断る
    waiting: Arc<Semaphore>,
    /// パスワードを間違えた回数
    pub attempts: Attempts,
}

impl Auth {
    pub fn new(pool: SqlitePool) -> Self {
        Auth {
            pool,
            hashing: Arc::new(Semaphore::new(2)),
            waiting: Arc::new(Semaphore::new(16)),
            attempts: Attempts::default(),
        }
    }

    /// 認証が要るか (ユーザーが 1 人でもいれば要る。止めてあるユーザーも数える)
    pub async fn required(&self) -> Result<bool> {
        Ok(sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users)")
            .fetch_one(&self.pool)
            .await?)
    }

    // ---- 認証

    /// トークンを確かめる。持ち主が止めてあれば通さない
    pub async fn check_token(&self, token: &str) -> Result<Option<Principal>> {
        let hash = sha256(token.as_bytes());
        let row: Option<(i64, i64, String, String, Option<i64>)> = sqlx::query_as(
            "SELECT t.id, u.id, u.name, u.role, t.last_used_at FROM api_tokens t \
             JOIN users u ON u.id = t.user_id WHERE t.hash = ? AND u.disabled = 0",
        )
        .bind(&hash[..])
        .fetch_optional(&self.pool)
        .await?;
        let Some((token_id, user_id, name, role, last_used)) = row else {
            return Ok(None);
        };
        let now = now();
        if last_used.is_none_or(|t| now - t >= TOUCH_SECONDS) {
            sqlx::query("UPDATE api_tokens SET last_used_at = ? WHERE id = ?")
                .bind(now)
                .bind(token_id)
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(Principal {
            user_id,
            name,
            role: role.parse()?,
            via: Via::Token(token_id),
        }))
    }

    /// セッションを確かめる。使われたら、切れるまでを延ばす
    pub async fn check_session(&self, id: &str) -> Result<Option<Principal>> {
        let hash = sha256(id.as_bytes());
        let now = now();
        let row: Option<(i64, String, String, i64, i64)> = sqlx::query_as(
            "SELECT u.id, u.name, u.role, s.last_seen_at, s.created_at FROM sessions s \
             JOIN users u ON u.id = s.user_id \
             WHERE s.id_hash = ? AND s.expires_at > ? AND s.created_at > ? AND u.disabled = 0",
        )
        .bind(&hash[..])
        .bind(now)
        .bind(now - MAX_SESSION_SECONDS)
        .fetch_optional(&self.pool)
        .await?;
        let Some((user_id, name, role, last_seen, created)) = row else {
            return Ok(None);
        };
        if now - last_seen >= TOUCH_SECONDS {
            sqlx::query("UPDATE sessions SET last_seen_at = ?, expires_at = ? WHERE id_hash = ?")
                .bind(now)
                .bind((now + SESSION_SECONDS).min(created + MAX_SESSION_SECONDS))
                .bind(&hash[..])
                .execute(&self.pool)
                .await?;
        }
        Ok(Some(Principal {
            user_id,
            name,
            role: role.parse()?,
            via: Via::Session(hash),
        }))
    }

    /// 前に通った相手が、まだ通るか。開いたままの流れ (SSE) のために、使ったことにはせず、
    /// 切れるまでも延ばさない。`None` は、ユーザーがいなくて認証なしで通った相手
    pub async fn still_valid(&self, who: Option<&Principal>) -> Result<bool> {
        let now = now();
        let query = match who.map(|w| &w.via) {
            None => return Ok(!self.required().await?),
            Some(Via::Session(hash)) => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM sessions s JOIN users u ON u.id = s.user_id \
                 WHERE s.id_hash = ? AND s.expires_at > ? AND s.created_at > ? AND u.disabled = 0)",
            )
            .bind(hash.to_vec())
            .bind(now)
            .bind(now - MAX_SESSION_SECONDS),
            Some(Via::Token(id)) => sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM api_tokens t JOIN users u ON u.id = t.user_id \
                 WHERE t.id = ? AND u.disabled = 0)",
            )
            .bind(*id),
        };
        Ok(query.fetch_one(&self.pool).await?)
    }

    /// ユーザー名とパスワードが正しければセッションを作り、その id を返す。
    /// いないユーザーでも同じだけ時間をかけ、いるかどうかを漏らさない
    pub async fn login(&self, name: &str, password: &str) -> Result<Option<String>> {
        if password.len() > MAX_PASSWORD_BYTES {
            return Ok(None);
        }
        let row: Option<(i64, Option<String>, bool)> =
            sqlx::query_as("SELECT id, password_hash, disabled FROM users WHERE name = ?")
                .bind(name)
                .fetch_optional(&self.pool)
                .await?;
        let (user_id, hash, disabled) = match row {
            Some((id, hash, disabled)) => (Some(id), hash, disabled),
            None => (None, None, true),
        };
        let matches = self.verify_password(password, hash).await?;
        let Some(user_id) = user_id.filter(|_| matches && !disabled) else {
            return Ok(None);
        };
        let id = encode_hex(&random_bytes()?);
        let now = now();
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
            .bind(now)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "INSERT INTO sessions (id_hash, user_id, created_at, expires_at, last_seen_at) \
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&sha256(id.as_bytes())[..])
        .bind(user_id)
        .bind(now)
        .bind(now + SESSION_SECONDS)
        .bind(now)
        .execute(&mut *tx)
        .await?;
        sqlx::query("UPDATE users SET last_login_at = ? WHERE id = ?")
            .bind(now)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Some(id))
    }

    /// そのセッションを終える
    pub async fn logout(&self, id: &str) -> Result<()> {
        sqlx::query("DELETE FROM sessions WHERE id_hash = ?")
            .bind(&sha256(id.as_bytes())[..])
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// そのユーザーのセッションをすべて終える (すべての端末からログアウト)。`keep` は残す
    pub async fn end_sessions(&self, name: &str, keep: Option<&Hash>) -> Result<u64> {
        let user_id = self.user_id(name).await?;
        let done = sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash IS NOT ?")
            .bind(user_id)
            .bind(keep.map(|h| h.to_vec()))
            .execute(&self.pool)
            .await?;
        Ok(done.rows_affected())
    }

    // ---- ユーザー

    /// ユーザーを作る。パスワードが無いユーザーは、パスワードを決めるまで画面からログインできない
    pub async fn add_user(&self, name: &str, role: Role, password: Option<&str>) -> Result<()> {
        check_name(name, "ユーザー名")?;
        let hash = match password {
            Some(p) => Some(self.hash_password(p).await?),
            None => None,
        };
        let done = sqlx::query(
            "INSERT INTO users (name, role, password_hash, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(name)
        .bind(role.as_str())
        .bind(hash)
        .bind(now())
        .execute(&self.pool)
        .await?;
        if done.rows_affected() == 0 {
            return Err(conflict(format!("ユーザー {name} はもういる")));
        }
        Ok(())
    }

    pub async fn users(&self) -> Result<Vec<UserInfo>> {
        self.select_users(None).await
    }

    pub async fn user(&self, name: &str) -> Result<UserInfo> {
        self.select_users(Some(name))
            .await?
            .pop()
            .ok_or_else(|| no_user(name))
    }

    async fn select_users(&self, name: Option<&str>) -> Result<Vec<UserInfo>> {
        type Row = (String, String, bool, bool, i64, Option<i64>, i64, i64);
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT u.name, u.role, u.disabled, u.password_hash IS NOT NULL, u.created_at, \
             u.last_login_at, \
             (SELECT COUNT(*) FROM api_tokens t WHERE t.user_id = u.id), \
             (SELECT COUNT(*) FROM sessions s WHERE s.user_id = u.id AND s.expires_at > ?) \
             FROM users u WHERE ? IS NULL OR u.name = ? ORDER BY u.name",
        )
        .bind(now())
        .bind(name)
        .bind(name)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(
                |(
                    name,
                    role,
                    disabled,
                    has_password,
                    created_at,
                    last_login_at,
                    tokens,
                    sessions,
                )| {
                    Ok(UserInfo {
                        name,
                        role: role.parse()?,
                        disabled,
                        has_password,
                        created_at,
                        last_login_at,
                        tokens,
                        sessions,
                    })
                },
            )
            .collect()
    }

    async fn user_id(&self, name: &str) -> Result<i64> {
        sqlx::query_scalar("SELECT id FROM users WHERE name = ?")
            .bind(name)
            .fetch_optional(&self.pool)
            .await?
            .ok_or_else(|| no_user(name))
    }

    /// パスワードを決め直す (管理者かコマンドから)。そのユーザーのセッションはすべて終える
    pub async fn set_password(&self, name: &str, password: &str) -> Result<()> {
        let user_id = self.user_id(name).await?;
        let hash = self.hash_password(password).await?;
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(hash)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 自分のパスワードを変える。いまのパスワードが違えば false。
    /// ほかの端末のセッションは終え、いま使っているものは残す
    pub async fn change_own_password(
        &self,
        who: &Principal,
        current: &str,
        new: &str,
    ) -> Result<bool> {
        let hash: Option<String> =
            sqlx::query_scalar("SELECT password_hash FROM users WHERE id = ?")
                .bind(who.user_id)
                .fetch_optional(&self.pool)
                .await?
                .flatten();
        if current.len() > MAX_PASSWORD_BYTES || !self.verify_password(current, hash).await? {
            return Ok(false);
        }
        let hash = self.hash_password(new).await?;
        let keep = match &who.via {
            Via::Session(h) => Some(h.to_vec()),
            Via::Token(_) => None,
        };
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
            .bind(hash)
            .bind(who.user_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM sessions WHERE user_id = ? AND id_hash IS NOT ?")
            .bind(who.user_id)
            .bind(keep)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(true)
    }

    /// 役割を変える。最後の管理者は閲覧者にできない
    pub async fn set_role(&self, name: &str, role: Role) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let user_id = user_id_in(&mut tx, name).await?;
        if role != Role::Admin {
            ensure_other_admin(&mut tx, user_id, "閲覧者にできない").await?;
        }
        sqlx::query("UPDATE users SET role = ? WHERE id = ?")
            .bind(role.as_str())
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 止める、または戻す。止めたユーザーのセッションは終える (トークンは残すが通らない)
    pub async fn set_disabled(&self, name: &str, disabled: bool) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let user_id = user_id_in(&mut tx, name).await?;
        if disabled {
            ensure_other_admin(&mut tx, user_id, "止められない").await?;
            sqlx::query("DELETE FROM sessions WHERE user_id = ?")
                .bind(user_id)
                .execute(&mut *tx)
                .await?;
        }
        sqlx::query("UPDATE users SET disabled = ? WHERE id = ?")
            .bind(disabled)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    /// 消す。そのユーザーのトークンとセッションも消える。最後の管理者は消せない
    pub async fn remove_user(&self, name: &str) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let user_id = user_id_in(&mut tx, name).await?;
        ensure_other_admin(&mut tx, user_id, "消せない").await?;
        sqlx::query("DELETE FROM users WHERE id = ?")
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    // ---- トークン

    /// そのユーザーのトークンを作る。トークンそのものは返す値にしか無い
    pub async fn add_token(&self, user: &str, name: &str) -> Result<NewToken> {
        check_name(name, "トークンの名前")?;
        let user_id = self.user_id(user).await?;
        let token = generate_token()?;
        let id: Option<i64> = sqlx::query_scalar(
            "INSERT INTO api_tokens (user_id, name, hash, created_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (user_id, name) DO NOTHING RETURNING id",
        )
        .bind(user_id)
        .bind(name)
        .bind(&sha256(token.as_bytes())[..])
        .bind(now())
        .fetch_optional(&self.pool)
        .await?;
        let id = id.ok_or_else(|| {
            conflict(format!(
                "{user} には名前 {name} のトークンがもうある。先に消すか、別の名前にする"
            ))
        })?;
        Ok(NewToken {
            id,
            user: user.to_owned(),
            name: name.to_owned(),
            token,
        })
    }

    /// トークンの一覧。`user` が無ければ全員の分
    pub async fn tokens(&self, user: Option<&str>) -> Result<Vec<TokenInfo>> {
        if let Some(user) = user {
            self.user_id(user).await?;
        }
        let rows: Vec<(i64, String, String, i64, Option<i64>)> = sqlx::query_as(
            "SELECT t.id, u.name, t.name, t.created_at, t.last_used_at FROM api_tokens t \
             JOIN users u ON u.id = t.user_id WHERE ? IS NULL OR u.name = ? \
             ORDER BY u.name, t.name",
        )
        .bind(user)
        .bind(user)
        .fetch_all(&self.pool)
        .await?;
        Ok(rows
            .into_iter()
            .map(|(id, user, name, created_at, last_used_at)| TokenInfo {
                id,
                user,
                name,
                created_at,
                last_used_at,
            })
            .collect())
    }

    /// そのユーザーのトークンを、id で消す
    pub async fn remove_token(&self, user: &str, id: i64) -> Result<()> {
        let user_id = self.user_id(user).await?;
        let done = sqlx::query("DELETE FROM api_tokens WHERE id = ? AND user_id = ?")
            .bind(id)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(AccountError::NotFound(format!("{user} にそのトークンは無い")).into());
        }
        Ok(())
    }

    /// そのユーザーのトークンを、名前で消す
    pub async fn remove_token_named(&self, user: &str, name: &str) -> Result<()> {
        let user_id = self.user_id(user).await?;
        let done = sqlx::query("DELETE FROM api_tokens WHERE name = ? AND user_id = ?")
            .bind(name)
            .bind(user_id)
            .execute(&self.pool)
            .await?;
        if done.rows_affected() == 0 {
            return Err(
                AccountError::NotFound(format!("{user} に名前 {name} のトークンは無い")).into(),
            );
        }
        Ok(())
    }

    // ---- 前の版のトークンのファイル

    /// 前の版のトークンのファイル (`<データベースのフォルダ>/tokens`) があれば、中のトークンを
    /// 最初の管理者のものとして取り込み、ファイルを `tokens.imported` に置き換える。
    /// 管理者がまだいなければ、パスワードの無い管理者 `admin` を作る。いままでのトークンは
    /// そのまま通る。何度呼んでもよい (取り込み済みのトークンは飛ばす)
    pub async fn import_token_file(&self, path: &Path) -> Result<Option<Imported>> {
        let file = TokenFile::load(path)?;
        if file.entries.is_empty() {
            return Ok(None);
        }
        let now = now();
        let mut tx = self.pool.begin().await?;
        let admin: Option<(i64, String)> = sqlx::query_as(
            "SELECT id, name FROM users WHERE role = 'admin' ORDER BY disabled, id LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let (user_id, user, created_user) = match admin {
            Some((id, name)) => (id, name, false),
            None => {
                let mut name = "admin".to_owned();
                let mut n = 1;
                loop {
                    let taken: bool =
                        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE name = ?)")
                            .bind(&name)
                            .fetch_one(&mut *tx)
                            .await?;
                    if !taken {
                        break;
                    }
                    n += 1;
                    name = format!("admin{n}");
                }
                let id: i64 = sqlx::query_scalar(
                    "INSERT INTO users (name, role, created_at) VALUES (?, 'admin', ?) RETURNING id",
                )
                .bind(&name)
                .bind(now)
                .fetch_one(&mut *tx)
                .await?;
                (id, name, true)
            }
        };
        let mut tokens = Vec::new();
        for entry in &file.entries {
            let known: bool =
                sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM api_tokens WHERE hash = ?)")
                    .bind(&entry.hash[..])
                    .fetch_one(&mut *tx)
                    .await?;
            if known {
                continue;
            }
            // 同じ名前のトークンがもうあれば、名前の後ろに -2、-3 … を付ける
            let mut name = entry.name.clone();
            let mut n = 1;
            loop {
                let taken: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM api_tokens WHERE user_id = ? AND name = ?)",
                )
                .bind(user_id)
                .bind(&name)
                .fetch_one(&mut *tx)
                .await?;
                if !taken {
                    break;
                }
                n += 1;
                name = format!("{}-{n}", entry.name);
            }
            sqlx::query(
                "INSERT INTO api_tokens (user_id, name, hash, created_at) VALUES (?, ?, ?, ?)",
            )
            .bind(user_id)
            .bind(&name)
            .bind(&entry.hash[..])
            .bind(now)
            .execute(&mut *tx)
            .await?;
            tokens.push(name);
        }
        tx.commit().await?;
        // 取り込んだので、元のファイルは読まないように名前を変える (消さずに残す)
        let moved = path.with_file_name(format!(
            "{}.imported",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("tokens")
        ));
        let moved_to = match std::fs::rename(path, &moved) {
            Ok(()) => Some(moved),
            Err(e) => {
                tracing::warn!(
                    "取り込んだトークンのファイル {} の名前を変えられない: {e}",
                    path.display()
                );
                None
            }
        };
        Ok(Some(Imported {
            user,
            created_user,
            tokens,
            moved_to,
        }))
    }

    // ---- パスワードのハッシュ

    /// 計算の順番を待つ。返したものは計算が終わるまで持つ (相手が接続を切っても、始めた計算は
    /// 続くので、計算する側に渡す)
    async fn turn(&self) -> Result<[OwnedSemaphorePermit; 2]> {
        let waiting = self.waiting.clone().try_acquire_owned();
        let waiting = waiting.map_err(|_| AccountError::Busy)?;
        Ok([waiting, self.hashing.clone().acquire_owned().await?])
    }

    async fn hash_password(&self, password: &str) -> Result<String> {
        check_password(password)?;
        let turn = self.turn().await?;
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            Argon2::default()
                .hash_password(password.as_bytes())
                .map(|h| h.to_string())
                .map_err(|e| anyhow!("パスワードのハッシュを作れない: {e}"))
        })
        .await?
    }

    /// パスワードがハッシュと合うか。ハッシュが無いときも同じだけ時間をかけて false を返す
    async fn verify_password(&self, password: &str, hash: Option<String>) -> Result<bool> {
        let turn = self.turn().await?;
        let password = password.to_owned();
        tokio::task::spawn_blocking(move || {
            let _turn = turn;
            let (hash, real) = match hash {
                Some(h) => (h, true),
                None => (dummy_hash().to_owned(), false),
            };
            let parsed = PasswordHash::new(&hash)
                .map_err(|e| anyhow!("パスワードのハッシュを読めない: {e}"))?;
            let ok = Argon2::default()
                .verify_password(password.as_bytes(), &parsed)
                .is_ok();
            Ok(ok && real)
        })
        .await?
    }
}

/// いないユーザーのログインでも、本物と同じだけ計算するためのハッシュ
fn dummy_hash() -> &'static str {
    static DUMMY: OnceLock<String> = OnceLock::new();
    DUMMY.get_or_init(|| {
        Argon2::default()
            .hash_password(b"hell-mon-dummy-password")
            .map(|h| h.to_string())
            .unwrap_or_default()
    })
}

async fn user_id_in(tx: &mut sqlx::SqliteConnection, name: &str) -> Result<i64> {
    sqlx::query_scalar("SELECT id FROM users WHERE name = ?")
        .bind(name)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(|| no_user(name))
}

/// そのユーザーが、止めていない最後の管理者なら断る
async fn ensure_other_admin(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    what: &str,
) -> Result<()> {
    let (is_admin, others): (bool, i64) = sqlx::query_as(
        "SELECT \
         EXISTS (SELECT 1 FROM users WHERE id = ? AND role = 'admin' AND disabled = 0), \
         (SELECT COUNT(*) FROM users WHERE id != ? AND role = 'admin' AND disabled = 0)",
    )
    .bind(user_id)
    .bind(user_id)
    .fetch_one(&mut *tx)
    .await?;
    if is_admin && others == 0 {
        return Err(conflict(format!(
            "止めていない管理者がほかにいないので、{what}。先にほかの管理者を作る"
        )));
    }
    Ok(())
}

/// ユーザー名とトークンの名前: 英小文字、数字、- と _ (64 文字まで)
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

fn check_name(name: &str, what: &str) -> Result<()> {
    if !valid_name(name) {
        return Err(invalid(format!(
            "{what}に使えるのは英小文字、数字、- と _ (64 文字まで)"
        )));
    }
    Ok(())
}

/// 新しく決めるパスワードを確かめる。
/// 長さは 8〜128 文字 (Unicode の文字数)。英数字、記号、空白、日本語などは使えて、
/// 制御文字 (改行、タブなど) だけは使えない
pub fn check_password(password: &str) -> Result<()> {
    let chars = password.chars().count();
    if !(MIN_PASSWORD_CHARS..=MAX_PASSWORD_CHARS).contains(&chars) {
        return Err(invalid(format!(
            "パスワードは {MIN_PASSWORD_CHARS}〜{MAX_PASSWORD_CHARS} 文字にする"
        )));
    }
    if password.chars().any(char::is_control) {
        return Err(invalid("パスワードに制御文字 (改行やタブなど) は使えない"));
    }
    Ok(())
}

/// 前の版のトークンのファイル。1 行に `名前 sha256:<16 進数>`。`#` で始まる行と空行は読み飛ばす。
/// いまは取り込むためにだけ読む ([`Auth::import_token_file`])
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenFile {
    pub entries: Vec<TokenEntry>,
}

/// 名前のついたトークン (のハッシュ)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenEntry {
    pub name: String,
    hash: Hash,
}

impl TokenFile {
    /// 読む。ファイルが無ければ空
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
}

fn now() -> i64 {
    OffsetDateTime::now_utc().unix_timestamp()
}

pub(crate) fn sha256(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

pub(crate) fn random_bytes() -> Result<Hash> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow!("乱数を取れない: {e}"))?;
    Ok(bytes)
}

fn generate_token() -> Result<String> {
    Ok(format!("{TOKEN_PREFIX}{}", encode_hex(&random_bytes()?)))
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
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
    use crate::store::SqliteStore;

    async fn auth() -> (tempfile::TempDir, Auth) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("db.sqlite"))
            .await
            .unwrap();
        (dir, Auth::new(store.pool().clone()))
    }

    fn kind(e: &anyhow::Error) -> Option<&AccountError> {
        e.downcast_ref::<AccountError>()
    }

    #[tokio::test]
    async fn users_log_in_with_a_password_and_keep_sessions_in_the_database() {
        let (dir, auth) = auth().await;
        assert!(!auth.required().await.unwrap());
        auth.add_user("miru", Role::Admin, Some("correct horse"))
            .await
            .unwrap();
        assert!(auth.required().await.unwrap());
        let e = auth.add_user("miru", Role::Viewer, None).await.unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::Conflict(_))));
        let e = auth
            .add_user("Bad Name", Role::Viewer, None)
            .await
            .unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::Invalid(_))));
        let e = auth
            .add_user("short", Role::Viewer, Some("1234567"))
            .await
            .unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::Invalid(_))));

        // データベースにパスワードは残らない
        let stored: String = sqlx::query_scalar("SELECT password_hash FROM users")
            .fetch_one(&auth.pool)
            .await
            .unwrap();
        assert!(stored.starts_with("$argon2id$") && !stored.contains("correct horse"));

        assert_eq!(auth.login("miru", "wrong password").await.unwrap(), None);
        assert_eq!(auth.login("nobody", "correct horse").await.unwrap(), None);
        let id = auth.login("miru", "correct horse").await.unwrap().unwrap();
        let who = auth.check_session(&id).await.unwrap().unwrap();
        assert_eq!((who.name.as_str(), who.role), ("miru", Role::Admin));
        assert!(auth.check_session("").await.unwrap().is_none());
        // 中にあるのは id の SHA-256 だけ
        let stored: Vec<u8> = sqlx::query_scalar("SELECT id_hash FROM sessions")
            .fetch_one(&auth.pool)
            .await
            .unwrap();
        assert_eq!(stored, sha256(id.as_bytes()).to_vec());

        // serve を起動し直しても (同じデータベースを開き直しても) ログインしたまま
        let reopened = SqliteStore::open(&dir.path().join("db.sqlite"))
            .await
            .unwrap();
        let again = Auth::new(reopened.pool().clone());
        assert!(again.check_session(&id).await.unwrap().is_some());

        auth.logout(&id).await.unwrap();
        assert!(auth.check_session(&id).await.unwrap().is_none());
        let info = auth.user("miru").await.unwrap();
        assert!(info.has_password && info.last_login_at.is_some() && info.sessions == 0);
    }

    /// 盗まれたセッションを、使い続けるだけでいつまでも延ばせてはいけない
    #[tokio::test]
    async fn sessions_end_even_while_they_are_used() {
        let (_dir, auth) = auth().await;
        auth.add_user("miru", Role::Admin, Some("correct horse"))
            .await
            .unwrap();
        let id = auth.login("miru", "correct horse").await.unwrap().unwrap();
        let age = |days: i64| {
            sqlx::query("UPDATE sessions SET created_at = ?, last_seen_at = 0")
                .bind(now() - days * 86400)
                .execute(&auth.pool)
        };
        age(89).await.unwrap();
        assert!(auth.check_session(&id).await.unwrap().is_some());
        let left: i64 = sqlx::query_scalar("SELECT expires_at FROM sessions")
            .fetch_one(&auth.pool)
            .await
            .unwrap();
        assert!(left <= now() + 86400, "残りは 1 日");
        age(91).await.unwrap();
        assert!(auth.check_session(&id).await.unwrap().is_none());
    }

    /// 計算を待つ要求がたまり続けて、正しい人のログインまで遅くなってはいけない
    #[tokio::test]
    async fn too_many_waiting_logins_are_refused() {
        let (_dir, auth) = auth().await;
        auth.add_user("miru", Role::Admin, Some("correct horse"))
            .await
            .unwrap();
        let tries = (0..100).map(|_| auth.login("miru", "wrong password"));
        let answers = futures_util::future::join_all(tries).await;
        let busy = answers
            .iter()
            .filter(|a| matches!(a, Err(e) if matches!(kind(e), Some(AccountError::Busy))))
            .count();
        assert!((1..100).contains(&busy), "{busy}");
        assert!(auth.login("miru", "correct horse").await.unwrap().is_some());
    }

    #[tokio::test]
    async fn tokens_belong_to_users_and_stop_with_them() {
        let (_dir, auth) = auth().await;
        auth.add_user("miru", Role::Admin, Some("correct horse"))
            .await
            .unwrap();
        auth.add_user("guest", Role::Viewer, Some("guest password"))
            .await
            .unwrap();
        let mcp = auth.add_token("guest", "mcp").await.unwrap();
        assert!(mcp.token.starts_with(TOKEN_PREFIX) && mcp.token.len() == TOKEN_PREFIX.len() + 64);
        let e = auth.add_token("guest", "mcp").await.unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::Conflict(_))));
        // ユーザーが違えば同じ名前でもよい
        auth.add_token("miru", "mcp").await.unwrap();

        let who = auth.check_token(&mcp.token).await.unwrap().unwrap();
        assert_eq!((who.name.as_str(), who.role), ("guest", Role::Viewer));
        assert_eq!(who.via, Via::Token(mcp.id));
        assert!(auth.check_token(&mcp.token[1..]).await.unwrap().is_none());
        let listed = auth.tokens(Some("guest")).await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].last_used_at.is_some());
        assert_eq!(auth.tokens(None).await.unwrap().len(), 2);

        // 止めると、ログインもトークンも通らない。戻せば通る
        let id = auth
            .login("guest", "guest password")
            .await
            .unwrap()
            .unwrap();
        auth.set_disabled("guest", true).await.unwrap();
        assert!(auth.check_token(&mcp.token).await.unwrap().is_none());
        assert!(auth.check_session(&id).await.unwrap().is_none());
        assert_eq!(auth.login("guest", "guest password").await.unwrap(), None);
        auth.set_disabled("guest", false).await.unwrap();
        assert!(auth.check_token(&mcp.token).await.unwrap().is_some());
        // 止めたときのセッションは戻らない
        assert!(auth.check_session(&id).await.unwrap().is_none());

        // 人のトークンは消せない
        let e = auth.remove_token("miru", mcp.id).await.unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::NotFound(_))));
        auth.remove_token("guest", mcp.id).await.unwrap();
        assert!(auth.check_token(&mcp.token).await.unwrap().is_none());

        // ユーザーを消すとトークンも消える
        let other = auth.add_token("guest", "script").await.unwrap();
        auth.remove_user("guest").await.unwrap();
        assert!(auth.check_token(&other.token).await.unwrap().is_none());
        assert_eq!(auth.tokens(None).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn the_last_admin_stays() {
        let (_dir, auth) = auth().await;
        auth.add_user("miru", Role::Admin, None).await.unwrap();
        for e in [
            auth.set_role("miru", Role::Viewer).await.unwrap_err(),
            auth.set_disabled("miru", true).await.unwrap_err(),
            auth.remove_user("miru").await.unwrap_err(),
        ] {
            assert!(matches!(kind(&e), Some(AccountError::Conflict(_))), "{e}");
        }
        auth.add_user("second", Role::Admin, None).await.unwrap();
        auth.set_role("miru", Role::Viewer).await.unwrap();
        let e = auth.remove_user("second").await.unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::Conflict(_))));
        let e = auth.remove_user("nobody").await.unwrap_err();
        assert!(matches!(kind(&e), Some(AccountError::NotFound(_))));
    }

    #[tokio::test]
    async fn passwords_change_and_end_other_sessions() {
        let (_dir, auth) = auth().await;
        auth.add_user("miru", Role::Admin, Some("first password"))
            .await
            .unwrap();
        let here = auth.login("miru", "first password").await.unwrap().unwrap();
        let there = auth.login("miru", "first password").await.unwrap().unwrap();
        let who = auth.check_session(&here).await.unwrap().unwrap();
        assert!(!auth
            .change_own_password(&who, "wrong", "second password")
            .await
            .unwrap());
        assert!(auth
            .change_own_password(&who, "first password", "second password")
            .await
            .unwrap());
        assert!(auth.check_session(&here).await.unwrap().is_some());
        assert!(auth.check_session(&there).await.unwrap().is_none());
        assert_eq!(auth.login("miru", "first password").await.unwrap(), None);

        // 管理者が決め直すと、すべてのセッションが終わる
        auth.set_password("miru", "third password").await.unwrap();
        assert!(auth.check_session(&here).await.unwrap().is_none());
        assert!(auth
            .login("miru", "third password")
            .await
            .unwrap()
            .is_some());

        // すべての端末からログアウト
        let a = auth.login("miru", "third password").await.unwrap().unwrap();
        assert!(auth.end_sessions("miru", None).await.unwrap() >= 1);
        assert!(auth.check_session(&a).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn old_token_files_move_to_the_first_admin() {
        let (dir, auth) = auth().await;
        let path = dir.path().join("tokens");
        assert_eq!(auth.import_token_file(&path).await.unwrap(), None);

        // 前の版の形: トークンは hellmon_ + 64 桁、ファイルには SHA-256
        let token = format!("{TOKEN_PREFIX}{}", "ab".repeat(32));
        let other = format!("{TOKEN_PREFIX}{}", "cd".repeat(32));
        std::fs::write(
            &path,
            format!(
                "# メモ\nscript sha256:{}\nmcp sha256:{}\n",
                encode_hex(&sha256(token.as_bytes())),
                encode_hex(&sha256(other.as_bytes()))
            ),
        )
        .unwrap();
        let done = auth.import_token_file(&path).await.unwrap().unwrap();
        assert_eq!(done.user, "admin");
        assert!(done.created_user);
        assert_eq!(done.tokens, ["script", "mcp"]);
        assert!(!path.exists() && dir.path().join("tokens.imported").exists());

        let who = auth.check_token(&token).await.unwrap().unwrap();
        assert_eq!((who.name.as_str(), who.role), ("admin", Role::Admin));
        let admin = auth.user("admin").await.unwrap();
        assert!(!admin.has_password && admin.tokens == 2);

        // もう一度同じものを置いても、二重には取り込まない。管理者がいればその人のものにする
        std::fs::copy(dir.path().join("tokens.imported"), &path).unwrap();
        let again = auth.import_token_file(&path).await.unwrap().unwrap();
        assert_eq!((again.user.as_str(), again.created_user), ("admin", false));
        assert!(again.tokens.is_empty());
        assert_eq!(auth.tokens(None).await.unwrap().len(), 2);
    }

    #[test]
    fn rejects_broken_token_files() {
        let hash = "0".repeat(64);
        assert!(TokenFile::parse(&format!("# メモ\n\na sha256:{hash}\n")).is_ok());
        assert!(TokenFile::parse("a sha256:abc\n").is_err());
        assert!(TokenFile::parse(&format!("a {hash}\n")).is_err());
        assert!(TokenFile::parse(&format!("a sha256:{hash}\na sha256:{hash}\n")).is_err());
    }

    #[test]
    fn password_rules_are_length_in_characters_and_no_control_characters() {
        assert!(check_password("1234567").is_err());
        assert!(check_password("12345678").is_ok());
        assert!(check_password(&"a".repeat(128)).is_ok());
        assert!(check_password(&"a".repeat(129)).is_err());
        // 日本語、記号、空白は使える。長さはバイトではなく文字で数える
        assert!(check_password("ひみつのあいことば").is_ok());
        assert!(check_password(&"あ".repeat(128)).is_ok());
        assert!(check_password("p@ss w0rd!#$%^&*()").is_ok());
        assert!(check_password("😀😀😀😀😀😀😀😀").is_ok());
        // 制御文字は使えない
        assert!(check_password("password\n").is_err());
        assert!(check_password("pass\tword").is_err());
        assert!(check_password("pass\u{7f}word").is_err());
    }
}
