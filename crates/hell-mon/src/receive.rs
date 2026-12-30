//! 監査されるサーバーの報告の受け口 (`hell-mon receive`)。
//!
//! 画面と API を配る [`crate::web`] とは別のプロセスで、別のデータベースを使う。送る側は
//! 乗っ取られているかもしれないので、次のように扱う。
//!
//! - どのサーバーの報告かは、本文ではなくトークンで決める。トークンは書き込み専用で、ログを
//!   読める API のトークンとは別のもの。1 台も登録していなくても、必ずトークンを求める
//! - トークンを確かめるまで本文を読まない。大きさ、値の数、回数、残す量に上限がある
//! - 上限を超えたり、ディスクの空きが少なくなったりしたら、新しいものを断る。大量に送って古い記録を押し出すことはできない
//! - 中身は解釈しない。判定するのは監査ツールで、[`ReceiveStore::export`] で渡す
//!
//! 毎日の報告 (`/ingest/v1/inventory`) のほかに、監査ツールが CVE を 1 日に何度も照らすための、
//! パッケージだけの報告 (`/ingest/v1/packages`) も受ける。別の表に最新の 1 件だけを置き、毎日の報告の
//! 書き出しにも、量や回数の制限にも影響しない。

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use anyhow::{bail, ensure, Context as _, Result};
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, FromRequest as _, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use axum_server::accept::Accept;
use axum_server::tls_rustls::RustlsConfig;
use hell_mon_core::redact::redact_known;
use serde_json::{json, Value};
use sqlx::SqlitePool;
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::Sleep;

use crate::auth::{encode_hex, random_bytes, sha256, Hash};
use crate::config::Config;
use crate::web::ApiError;

const TOKEN_PREFIX: &str = "hellmon_ingest_";
/// 読める報告の形の版
const SCHEMA: u64 = 1;
/// 報告の大きさと値の数の上限。監査ツールが読む上限と同じ
const MAX_BODY: usize = 2 * 1024 * 1024;
const MAX_VALUES: usize = 100_000;
/// 1 台が 24 時間に送れる量と、残しておける量 (バイト)
const MAX_DAY: i64 = 4 * MAX_BODY as i64;
const MAX_HOST: i64 = 200 * 1024 * 1024;
/// 1 台が 24 時間に送れる、パッケージだけの報告の量。2 時間ごとなら、上限の大きさでも足りる。
/// 残すのは最新の 1 件だけなので、残す量の上限は要らない
const MAX_DAY_PACKAGES: i64 = 12 * MAX_BODY as i64;
/// ディスクの空きがこれより少なければ受け取らない。同じディスクのログの取り込みを止めないため
const MIN_FREE: u64 = 1024 * 1024 * 1024;
/// 1 台が 1 分に送れる回数。断ったものも数える
const MAX_PER_MINUTE: u32 = 10;
const MAX_CONNECTIONS: usize = 64;
/// 1 つのアドレスからの接続の数。1 台が枠を使い切って、ほかのサーバーの報告を止められないようにする
const MAX_PER_ADDRESS: usize = 4;
/// 1 つの接続の長さ。応答を読まずに枠を持ち続ける相手も、これで切る
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(120);
/// 同時に読み解く報告の数 (全部のサーバーで)
const MAX_PARSING: usize = 2;
const BODY_TIMEOUT: Duration = Duration::from_secs(60);
const HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// これより先の時刻の報告は断る。後から届く正しい報告より新しく見えてしまう
const MAX_FUTURE: time::Duration = time::Duration::minutes(10);
const DAY_MS: i64 = 24 * 60 * 60 * 1000;
/// 監査ツールに渡す、比べるための前の報告の日数。1 日 (UTC) に 1 件だけ選ぶのは、続けて送って、
/// 変わる前の報告を比べる相手から外すことを防ぐため
const HISTORY_DAYS: usize = 7;

const MIGRATIONS: &[&str] = &["
CREATE TABLE hosts (
    -- 消したサーバーの番号を使い回すと、処理中だった報告が別のサーバーのものになる
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    -- フォルダの名前になる。macOS では大文字と小文字だけの違いはぶつかる
    name          TEXT NOT NULL UNIQUE COLLATE NOCASE,
    token_hash    BLOB NOT NULL UNIQUE,
    -- 最後に断った理由 (こちらで決めた文だけ) と、その時刻
    last_error    TEXT,
    last_error_at INTEGER
);
-- 時刻はどれも UNIX 時刻のミリ秒
CREATE TABLE inventory (
    id            INTEGER PRIMARY KEY,
    host_id       INTEGER NOT NULL REFERENCES hosts (id) ON DELETE CASCADE,
    received_at   INTEGER NOT NULL,
    -- サーバーの申告
    generated_at  INTEGER NOT NULL,
    agent_version TEXT NOT NULL,
    -- 届いたままの本文の SHA-256。同じものは 2 度保存しない
    sha256        BLOB NOT NULL,
    -- 届いた長さと body の長さの、大きいほう
    size          INTEGER NOT NULL,
    -- 秘密らしい文字列を隠した JSON
    body          TEXT NOT NULL,
    UNIQUE (host_id, sha256)
);
CREATE INDEX inventory_received ON inventory (host_id, received_at);
"];

/// パッケージだけの報告。1 台に 1 行。[`MIGRATIONS`] に足すとデータベースの版が上がり、前の版の hell-mon に
/// 戻したときに開けなくなる。前の版はこの表に触れないので、版を上げずに、無ければ作る
const PACKAGES: &str = "
CREATE TABLE IF NOT EXISTS packages (
    host_id       INTEGER PRIMARY KEY REFERENCES hosts (id) ON DELETE CASCADE,
    -- 受け取ったものが無く、断っただけなら NULL
    received_at   INTEGER,
    sha256        BLOB,
    body          TEXT,
    -- この 24 時間の始まりと、そこから受け取った量 (バイト)
    window_at     INTEGER NOT NULL DEFAULT 0,
    window_size   INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT,
    last_error_at INTEGER
);
";

/// 報告の種類。送る先のパスで決まる
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Kind {
    /// 1 日 1 回の、全部のモジュールの報告
    Inventory,
    /// 1 日に何度も送る、パッケージの版だけの報告
    Packages,
}

fn now_ms() -> i64 {
    to_ms(OffsetDateTime::now_utc())
}

fn to_ms(at: OffsetDateTime) -> i64 {
    (at.unix_timestamp_nanos() / 1_000_000) as i64
}

/// 登録したサーバーの様子
#[derive(Debug)]
pub struct HostStatus {
    pub name: String,
    pub reports: i64,
    /// 毎日の報告
    pub inventory: Arrival,
    /// パッケージだけの報告。送っていなければ、どれも `None`
    pub packages: Arrival,
}

impl HostStatus {
    pub fn arrival(&self, kind: Kind) -> &Arrival {
        match kind {
            Kind::Inventory => &self.inventory,
            Kind::Packages => &self.packages,
        }
    }
}

/// 最後に受け取った時刻と、最後に断った理由。時刻は UNIX 時刻のミリ秒
#[derive(Debug)]
pub struct Arrival {
    pub received_at: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_at: Option<i64>,
}

impl Arrival {
    /// 最後に受け取ったあとで断った理由
    pub fn rejected(&self) -> Option<(i64, &str)> {
        let at = self.last_error_at?;
        (Some(at) > self.received_at).then_some((at, self.last_error.as_deref()?))
    }
}

/// 報告とトークンの保存先
#[derive(Debug, Clone)]
pub struct ReceiveStore {
    pool: SqlitePool,
    dir: PathBuf,
}

/// トークンで確かめたサーバー。本文を待つあいだに登録が消えたり、トークンが作り直されたりする
#[derive(Debug, Clone, Copy)]
struct Host {
    id: i64,
    token: Hash,
}

struct Report {
    generated_at: i64,
    agent_version: String,
    body: String,
}

impl ReceiveStore {
    /// 開く (無ければ作る)。フォルダは持ち主だけが読める。持ち主でないユーザー (root も) で
    /// 開くと、受け口が書けないファイルができるので断る
    pub async fn open(path: &Path) -> Result<Self> {
        let dir = path.parent().context("データベースのフォルダが無い")?;
        private_dir(dir)?;
        private_file(path, None)?;
        let pool = crate::store::open_pool(path, MIGRATIONS, true).await?;
        sqlx::raw_sql(PACKAGES).execute(&pool).await?;
        Ok(ReceiveStore {
            pool,
            dir: dir.to_owned(),
        })
    }

    /// サーバーを登録して、トークンを返す。トークンそのものは残さない
    pub async fn add(&self, name: &str) -> Result<String> {
        ensure!(
            valid_host(name),
            "名前は英数字で始め、英数字と . - _ だけにする (253 文字まで)"
        );
        let (token, hash) = new_token()?;
        let done = sqlx::query(
            "INSERT INTO hosts (name, token_hash) VALUES (?, ?) ON CONFLICT DO NOTHING",
        )
        .bind(name)
        .bind(&hash[..])
        .execute(&self.pool)
        .await?;
        ensure!(
            done.rows_affected() == 1,
            "{name} はもう登録してある。トークンを作り直すなら rotate"
        );
        Ok(token)
    }

    /// トークンを作り直す。前のものはすぐに使えなくなる
    pub async fn rotate(&self, name: &str) -> Result<String> {
        let (token, hash) = new_token()?;
        let done = sqlx::query("UPDATE hosts SET token_hash = ? WHERE name = ?")
            .bind(&hash[..])
            .bind(name)
            .execute(&self.pool)
            .await?;
        ensure!(done.rows_affected() == 1, "{name} は登録していない");
        Ok(token)
    }

    /// 登録と、そのサーバーの報告を消す
    pub async fn remove(&self, name: &str) -> Result<()> {
        let done = sqlx::query("DELETE FROM hosts WHERE name = ?")
            .bind(name)
            .execute(&self.pool)
            .await?;
        ensure!(done.rows_affected() == 1, "{name} は登録していない");
        crate::store::shrink(&self.pool).await
    }

    pub async fn hosts(&self) -> Result<Vec<HostStatus>> {
        type Times = (Option<i64>, Option<String>, Option<i64>);
        let arrival = |(received_at, last_error, last_error_at): Times| Arrival {
            received_at,
            last_error,
            last_error_at,
        };
        type Row = (
            String,
            i64,
            Option<i64>,
            Option<String>,
            Option<i64>,
            Option<i64>,
            Option<String>,
            Option<i64>,
        );
        let rows: Vec<Row> = sqlx::query_as(
            "SELECT h.name, COUNT(i.id) AS reports, MAX(i.received_at) AS received_at, \
                    h.last_error, h.last_error_at, \
                    p.received_at, p.last_error, p.last_error_at \
             FROM hosts h LEFT JOIN inventory i ON i.host_id = h.id \
                 LEFT JOIN packages p ON p.host_id = h.id \
             GROUP BY h.id ORDER BY h.name",
        )
        .fetch_all(&self.pool)
        .await?;
        let status = |row: Row| HostStatus {
            name: row.0,
            reports: row.1,
            inventory: arrival((row.2, row.3, row.4)),
            packages: arrival((row.5, row.6, row.7)),
        };
        Ok(rows.into_iter().map(status).collect())
    }

    async fn host_of(&self, token: &str) -> Result<Option<Host>> {
        // 形の違うものは、データベースに聞くまでもない
        if token.len() != TOKEN_PREFIX.len() + 64 || !token.starts_with(TOKEN_PREFIX) {
            return Ok(None);
        }
        let token = sha256(token.as_bytes());
        let id = sqlx::query_scalar("SELECT id FROM hosts WHERE token_hash = ?")
            .bind(&token[..])
            .fetch_optional(&self.pool)
            .await?;
        Ok(id.map(|id| Host { id, token }))
    }

    async fn has(&self, kind: Kind, host: i64, hash: &Hash) -> Result<bool> {
        Ok(sqlx::query_scalar(match kind {
            Kind::Inventory => {
                "SELECT EXISTS (SELECT 1 FROM inventory WHERE host_id = ? AND sha256 = ?)"
            }
            Kind::Packages => {
                "SELECT EXISTS (SELECT 1 FROM packages WHERE host_id = ? AND sha256 = ?)"
            }
        })
        .bind(host)
        .bind(&hash[..])
        .fetch_one(&self.pool)
        .await?)
    }

    /// この 24 時間に受け取った、パッケージだけの報告の量 (バイト)
    async fn packages_used(&self, host: i64) -> Result<i64> {
        let size: Option<i64> = sqlx::query_scalar(
            "SELECT window_size FROM packages WHERE host_id = ? AND window_at > ?",
        )
        .bind(host)
        .bind(now_ms() - DAY_MS)
        .fetch_optional(&self.pool)
        .await?;
        Ok(size.unwrap_or(0))
    }

    /// 残っている量と、この 24 時間に受け取った量 (バイト)
    async fn used(&self, host: i64) -> Result<(i64, i64)> {
        Ok(sqlx::query_as(
            "SELECT COALESCE(SUM(size), 0), \
                    COALESCE(SUM(CASE WHEN received_at > ? THEN size END), 0) \
             FROM inventory WHERE host_id = ?",
        )
        .bind(now_ms() - DAY_MS)
        .bind(host)
        .fetch_one(&self.pool)
        .await?)
    }

    /// 新しく保存したら `true`。同じものがもうあるか、トークンがもう使えなければ `false`
    async fn save(&self, host: Host, hash: &Hash, size: usize, report: &Report) -> Result<bool> {
        let done = sqlx::query(
            "INSERT INTO inventory \
                 (host_id, received_at, generated_at, agent_version, sha256, size, body) \
             SELECT id, ?, ?, ?, ?, ?, ? FROM hosts WHERE id = ? AND token_hash = ? \
             ON CONFLICT DO NOTHING",
        )
        .bind(now_ms())
        .bind(report.generated_at)
        .bind(&report.agent_version)
        .bind(&hash[..])
        .bind(size as i64)
        .bind(&report.body)
        .bind(host.id)
        .bind(&host.token[..])
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// パッケージだけの報告を、前のものと置き換える。トークンがもう使えなければ `false`
    async fn save_packages(
        &self,
        host: Host,
        hash: &Hash,
        size: usize,
        report: &Report,
    ) -> Result<bool> {
        let now = now_ms();
        let done = sqlx::query(
            "INSERT INTO packages (host_id, received_at, sha256, body, window_at, window_size) \
             SELECT id, ?1, ?2, ?3, ?1, ?4 FROM hosts WHERE id = ?5 AND token_hash = ?6 \
             ON CONFLICT (host_id) DO UPDATE SET \
                 received_at = excluded.received_at, sha256 = excluded.sha256, body = excluded.body, \
                 window_size = excluded.window_size \
                     + CASE WHEN window_at > ?7 THEN window_size ELSE 0 END, \
                 window_at = CASE WHEN window_at > ?7 THEN window_at ELSE excluded.window_at END",
        )
        .bind(now)
        .bind(&hash[..])
        .bind(&report.body)
        .bind(size as i64)
        .bind(host.id)
        .bind(&host.token[..])
        .bind(now - DAY_MS)
        .execute(&self.pool)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// 断った理由を残す。同じ理由が続くあいだは、1 分に 1 度だけ書く
    async fn reject(&self, kind: Kind, host: Host, reason: &str) -> Result<()> {
        let now = now_ms();
        sqlx::query(match kind {
            Kind::Inventory => {
                "UPDATE hosts SET last_error = ?1, last_error_at = ?2 \
                 WHERE id = ?3 AND token_hash = ?4 AND (last_error IS NOT ?1 \
                     OR last_error_at < ?2 - 60000 \
                     OR last_error_at <= (SELECT MAX(received_at) FROM inventory WHERE host_id = ?3))"
            }
            Kind::Packages => {
                "INSERT INTO packages (host_id, last_error, last_error_at) \
                 SELECT id, ?1, ?2 FROM hosts WHERE id = ?3 AND token_hash = ?4 \
                 ON CONFLICT (host_id) DO UPDATE SET \
                     last_error = excluded.last_error, last_error_at = excluded.last_error_at \
                 WHERE last_error IS NOT ?1 OR last_error_at < ?2 - 60000 \
                     OR last_error_at <= received_at"
            }
        })
        .bind(reason)
        .bind(now)
        .bind(host.id)
        .bind(&host.token[..])
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// 期限を過ぎた報告を消す
    pub async fn purge(&self, retention_days: u32) -> Result<u64> {
        let limit = now_ms() - i64::from(retention_days) * DAY_MS;
        let mut count = 0;
        for sql in [
            "DELETE FROM inventory WHERE received_at < ?",
            "DELETE FROM packages WHERE MAX(COALESCE(received_at, 0), COALESCE(last_error_at, 0)) < ?",
        ] {
            let done = sqlx::query(sql).bind(limit).execute(&self.pool).await?;
            count += done.rows_affected();
        }
        if count > 0 {
            crate::store::shrink(&self.pool).await?;
        }
        Ok(count)
    }

    /// 監査ツールが読む形 (`<dir>/<ホスト>/<受け取った時刻>.json`) で書き出す。`dir` は、無いか
    /// 空のフォルダだけ。1 度も届いていないホストも、空のフォルダを作って知らせる。
    /// 毎日の報告は日ごとの最後のもの、パッケージだけの報告は最新の 1 件を出す。書き出したホストの様子を返す
    pub async fn export(&self, dir: &Path, kind: Kind) -> Result<Vec<HostStatus>> {
        private_dir(dir)?;
        ensure!(
            std::fs::read_dir(dir)?.next().is_none(),
            "{} が空でない",
            dir.display()
        );
        let hosts = self.hosts().await?;
        for host in &hosts {
            let dir = dir.join(&host.name);
            private_dir(&dir)?;
            if kind == Kind::Packages {
                let latest: Option<(i64, String)> = sqlx::query_as(
                    "SELECT p.received_at, p.body FROM packages p JOIN hosts h ON h.id = p.host_id \
                     WHERE h.name = ? AND p.received_at IS NOT NULL AND p.body IS NOT NULL",
                )
                .bind(&host.name)
                .fetch_optional(&self.pool)
                .await?;
                if let Some((at, body)) = latest {
                    private_file(&dir.join(file_name(at)?), Some(body.as_bytes()))?;
                }
                continue;
            }
            let all: Vec<(i64, i64)> = sqlx::query_as(
                "SELECT i.id, i.received_at FROM inventory i JOIN hosts h ON h.id = i.host_id \
                 WHERE h.name = ? ORDER BY i.received_at DESC, i.id DESC",
            )
            .bind(&host.name)
            .fetch_all(&self.pool)
            .await?;
            // 新しい順に見て、日が変わったところだけを選ぶ
            let mut day = None;
            let chosen = all
                .into_iter()
                .filter(|(_, at)| day.replace(at / DAY_MS) != Some(at / DAY_MS));
            for (id, at) in chosen.take(HISTORY_DAYS + 1) {
                let body: String = sqlx::query_scalar("SELECT body FROM inventory WHERE id = ?")
                    .bind(id)
                    .fetch_one(&self.pool)
                    .await?;
                private_file(&dir.join(file_name(at)?), Some(body.as_bytes()))?;
            }
        }
        Ok(hosts)
    }
}

/// 書き出すファイルの名前。受け取った時刻
fn file_name(ms: i64) -> Result<String> {
    let at = OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)?;
    Ok(at.format(format_description!(
        "[year][month][day]T[hour][minute][second][subsecond digits:3]Z.json"
    ))?)
}

/// inventory の名前。書き出すときにフォルダの名前になる
fn valid_host(name: &str) -> bool {
    name.len() <= 253
        && name.starts_with(|c: char| c.is_ascii_alphanumeric())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

fn new_token() -> Result<(String, Hash)> {
    let token = format!("{TOKEN_PREFIX}{}", encode_hex(&random_bytes()?));
    let hash = sha256(token.as_bytes());
    Ok((token, hash))
}

/// 持ち主だけが読めるフォルダを用意する。もうあれば、自分のものかを確かめる
fn private_dir(dir: &Path) -> Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder
        .create(dir)
        .with_context(|| format!("{} を作れない", dir.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let owner = std::fs::metadata(dir)?.uid();
        ensure!(
            owner == rustix::process::geteuid().as_raw(),
            "{} は別のユーザーのもの。持ち主のユーザーで動かすこと (Linux のサービスなら sudo -u hell-mon)",
            dir.display()
        );
    }
    Ok(())
}

/// 持ち主だけが読めるファイルを作る。`body` があれば新しく作って書き、無ければ、あるものを残す
pub(crate) fn private_file(path: &Path, body: Option<&[u8]>) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).create_new(body.is_some());
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .and_then(|mut file| io::Write::write_all(&mut file, body.unwrap_or_default()))
        .with_context(|| format!("{} に書けない", path.display()))
}

// ---- 受け取る

#[derive(Debug)]
struct Receiver {
    store: ReceiveStore,
    parsing: Arc<Semaphore>,
    turns: Turns,
}

/// 1 台の 1 種類ごとに数える。パッケージだけの報告が、毎日の報告を待たせないようにする
type Turns = Arc<Mutex<HashMap<(i64, Kind), Turn>>>;

/// 処理中かどうかと、この 1 分の回数
#[derive(Debug)]
struct Turn {
    busy: bool,
    since: Instant,
    count: u32,
}

/// そのホストの処理中の印。捨てると、次の要求を受けられるようになる
struct Busy(Turns, (i64, Kind));

impl Busy {
    fn start(turns: &Turns, who: (i64, Kind)) -> Option<Self> {
        let mut all = turns.lock().unwrap_or_else(PoisonError::into_inner);
        let turn = all.entry(who).or_insert_with(|| Turn {
            busy: false,
            since: Instant::now(),
            count: 0,
        });
        if turn.since.elapsed() >= Duration::from_secs(60) {
            (turn.since, turn.count) = (Instant::now(), 0);
        }
        turn.count = turn.count.saturating_add(1);
        if turn.busy || turn.count > MAX_PER_MINUTE {
            return None;
        }
        turn.busy = true;
        Some(Busy(turns.clone(), who))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(turn) = all.get_mut(&self.1) {
            turn.busy = false;
        }
    }
}

pub fn router(store: ReceiveStore) -> Router {
    let receiver = Receiver {
        store,
        parsing: Arc::new(Semaphore::new(MAX_PARSING)),
        turns: Arc::default(),
    };
    let at = |kind| post(move |state, request| ingest(state, request, kind));
    Router::new()
        .route("/ingest/v1/inventory", at(Kind::Inventory))
        .route("/ingest/v1/packages", at(Kind::Packages))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .with_state(Arc::new(receiver))
}

async fn ingest(State(receiver): State<Arc<Receiver>>, request: Request, kind: Kind) -> Response {
    let failed = match receiver.receive(request, kind).await {
        Ok(true) => {
            return (StatusCode::CREATED, Json(json!({"result": "stored"}))).into_response()
        }
        Ok(false) => return Json(json!({"result": "duplicate"})).into_response(),
        Err(e) => e,
    };
    let extra = match failed.0 {
        StatusCode::UNAUTHORIZED => Some((header::WWW_AUTHENTICATE, "Bearer")),
        StatusCode::TOO_MANY_REQUESTS => Some((header::RETRY_AFTER, "60")),
        _ => None,
    };
    let mut response = failed.into_response();
    if let Some((name, value)) = extra {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}

fn refuse(status: StatusCode, reason: &str) -> ApiError {
    ApiError(status, reason.to_owned())
}

impl Receiver {
    async fn receive(&self, request: Request, kind: Kind) -> Result<bool, ApiError> {
        let token = request
            .headers()
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .unwrap_or_default();
        let host = self
            .store
            .host_of(token)
            .await?
            .ok_or_else(|| refuse(StatusCode::UNAUTHORIZED, "トークンが無いか、違う"))?;
        // 断ったことを書くのにも手間がかかるので、回数の制限を先に見る
        let busy = Busy::start(&self.turns, (host.id, kind)).ok_or_else(|| {
            refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "前の報告を処理しているか、回数が多すぎる",
            )
        })?;
        let result = self.accept(kind, host, busy, request).await;
        if let Err(ApiError(status, reason)) = &result {
            if status.is_client_error() || *status == StatusCode::INSUFFICIENT_STORAGE {
                self.store.reject(kind, host, reason).await?;
            }
        }
        result
    }

    async fn check_amount(&self, kind: Kind, host: Host, size: usize) -> Result<(), ApiError> {
        let size = size as i64;
        let over = match kind {
            Kind::Inventory => {
                let (kept, today) = self.store.used(host.id).await?;
                today + size > MAX_DAY || kept + size > MAX_HOST
            }
            Kind::Packages => self.store.packages_used(host.id).await? + size > MAX_DAY_PACKAGES,
        };
        if over {
            return Err(refuse(
                StatusCode::TOO_MANY_REQUESTS,
                "このサーバーの報告の量が上限を超えた",
            ));
        }
        Ok(())
    }

    async fn accept(
        &self,
        kind: Kind,
        host: Host,
        busy: Busy,
        request: Request,
    ) -> Result<bool, ApiError> {
        check_headers(request.headers())?;
        let body = tokio::time::timeout(BODY_TIMEOUT, Bytes::from_request(request, &()))
            .await
            .map_err(|_| refuse(StatusCode::REQUEST_TIMEOUT, "本文が時間内に届かない"))?
            .map_err(|e| match e.status() {
                StatusCode::PAYLOAD_TOO_LARGE => {
                    refuse(StatusCode::PAYLOAD_TOO_LARGE, "報告が大きすぎる")
                }
                _ => refuse(StatusCode::BAD_REQUEST, "本文を読めない"),
            })?;
        let hash = sha256(&body);
        if self.store.has(kind, host.id, &hash).await? {
            return Ok(false);
        }
        let size = body.len();
        self.check_amount(kind, host, size).await?;
        let space = rustix::fs::statvfs(&self.store.dir).map_err(anyhow::Error::from)?;
        if space.f_bavail.saturating_mul(space.f_frsize) < MIN_FREE {
            tracing::error!("ディスクの空きが少ないので、報告を断った");
            return Err(refuse(
                StatusCode::INSUFFICIENT_STORAGE,
                "受け口のディスクの空きが少ない",
            ));
        }
        let permit = self.parsing.clone().acquire_owned().await;
        // 始めた処理は、相手が接続を切っても終わりまで動く。印と枠も、そのあいだは返さない
        let (report, _busy) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            (read_report(&body, kind), busy)
        })
        .await
        .map_err(anyhow::Error::from)?;
        // 1e15 のような短い書き方の数は、書き直すと伸びる。残す量は長いほうで数える
        let report = report?;
        let size = size.max(report.body.len());
        self.check_amount(kind, host, size).await?;
        let saved = match kind {
            Kind::Inventory => self.store.save(host, &hash, size, &report).await?,
            Kind::Packages => self.store.save_packages(host, &hash, size, &report).await?,
        };
        if !saved && !self.store.has(kind, host.id, &hash).await? {
            return Err(refuse(StatusCode::UNAUTHORIZED, "トークンが使えなくなった"));
        }
        Ok(saved)
    }
}

fn check_headers(headers: &HeaderMap) -> Result<(), ApiError> {
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"));
    if !json || headers.contains_key(header::CONTENT_ENCODING) {
        return Err(refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "本文は、圧縮していない application/json だけ",
        ));
    }
    Ok(())
}

/// 値は、開き括弧かコンマの後にしか無い。文字列の中のものは数えない
/// (ファイル名などにコンマを並べて、報告を受け取れなくできないようにする)
fn count_values(body: &[u8]) -> usize {
    let (mut count, mut text, mut escaped) = (0, false, false);
    for byte in body {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = text,
            b'"' => text = !text,
            b'{' | b'[' | b',' if !text => count += 1,
            _ => {}
        }
    }
    count
}

/// 版、時刻、種類だけを確かめ、秘密らしい文字列を隠す。中身の形は確かめない
fn read_report(body: &[u8], kind: Kind) -> Result<Report, ApiError> {
    let bad = |reason| refuse(StatusCode::BAD_REQUEST, reason);
    // 小さな値を並べた本文は、読むと何十倍にも膨らむ
    if count_values(body) > MAX_VALUES {
        return Err(refuse(
            StatusCode::PAYLOAD_TOO_LARGE,
            "報告の中の値が多すぎる",
        ));
    }
    let mut report: Value =
        serde_json::from_slice(body).map_err(|_| bad("本文を JSON として読めない"))?;
    if report["schema"].as_u64() != Some(SCHEMA) {
        return Err(refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "対応していない版の報告",
        ));
    }
    let (Some(agent_version), Some(generated_at), true) = (
        report["agent_version"].as_str(),
        report["generated_at"]
            .as_str()
            .and_then(|t| OffsetDateTime::parse(t, &Rfc3339).ok()),
        report["modules"].is_object(),
    ) else {
        return Err(bad(
            "agent_version、generated_at、modules のどれかが正しくない",
        ));
    };
    // 取り違えると、毎日の報告からほかのモジュールが消えたように見えるか、置いてあった一覧が無くなる
    let partial = report["partial"] == true;
    let mixed = match kind {
        Kind::Inventory => {
            partial.then_some("一部のモジュールだけの報告は、毎日の報告として受け取らない")
        }
        Kind::Packages => (!partial || !report["modules"]["packages"].is_object())
            .then_some("パッケージだけの報告でない"),
    };
    if let Some(reason) = mixed {
        return Err(refuse(StatusCode::UNPROCESSABLE_ENTITY, reason));
    }
    if generated_at > OffsetDateTime::now_utc() + MAX_FUTURE {
        return Err(refuse(
            StatusCode::UNPROCESSABLE_ENTITY,
            "報告の時刻が先になっている (サーバーの時計のずれ)",
        ));
    }
    let agent_version = agent_version
        .chars()
        .filter(|c| c.is_ascii_graphic())
        .take(64)
        .collect();
    mask(&mut report);
    let body = report.to_string();
    // 隠すと少し伸びることがある。監査ツールが読めない大きさのものは残さない
    if body.len() > MAX_BODY {
        return Err(refuse(StatusCode::PAYLOAD_TOO_LARGE, "報告が大きすぎる"));
    }
    Ok(Report {
        generated_at: to_ms(generated_at),
        agent_version,
        body,
    })
}

fn mask(value: &mut Value) {
    match value {
        Value::String(text) => {
            if let std::borrow::Cow::Owned(masked) = redact_known(text) {
                *text = masked;
            }
        }
        Value::Array(items) => items.iter_mut().for_each(mask),
        Value::Object(items) => items.values_mut().for_each(mask),
        _ => {}
    }
}

// ---- 待ち受ける

/// 接続の枠。待ち受けるアドレスの全部で分け合う
#[derive(Debug)]
pub(crate) struct Slots {
    total: usize,
    per_address: usize,
    used: Mutex<Used>,
}

#[derive(Debug, Default)]
struct Used {
    by_address: HashMap<IpAddr, usize>,
    /// 断ったことを最後にログに書いた時刻
    logged: Option<Instant>,
}

/// 1 つの接続の枠。接続が終わると返る
#[derive(Debug)]
struct Slot {
    slots: Arc<Slots>,
    address: IpAddr,
}

impl Slots {
    pub(crate) fn new(total: usize, per_address: usize) -> Arc<Self> {
        Arc::new(Slots {
            total,
            per_address,
            used: Mutex::default(),
        })
    }

    fn take(self: &Arc<Self>, peer: IpAddr) -> io::Result<Slot> {
        let address = crate::attempts::sender(peer);
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let mine = used.by_address.get(&address).copied().unwrap_or(0);
        if mine >= self.per_address || used.by_address.values().sum::<usize>() >= self.total {
            let minute = Duration::from_secs(60);
            if used.logged.is_none_or(|at| at.elapsed() >= minute) {
                used.logged = Some(Instant::now());
                tracing::warn!("{peer} からの接続を断った。つながっている数が上限を超えた");
            }
            return Err(io::Error::other("つながっている数が上限を超えた"));
        }
        used.by_address.insert(address, mine + 1);
        Ok(Slot {
            slots: self.clone(),
            address,
        })
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut used = self
            .slots
            .used
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(n) = used.by_address.get_mut(&self.address) {
            *n -= 1;
            if *n == 0 {
                used.by_address.remove(&self.address);
            }
        }
    }
}

/// 枠を持ち、決めた長さ (あれば) を過ぎると読み書きが失敗する接続
pub(crate) struct Connection {
    stream: TcpStream,
    end: Option<Pin<Box<Sleep>>>,
    _slot: Slot,
}

impl Connection {
    fn check_time(&mut self, cx: &mut TaskContext<'_>) -> io::Result<()> {
        match self.end.as_mut().map(|end| end.as_mut().poll(cx)) {
            Some(Poll::Ready(())) => Err(io::ErrorKind::TimedOut.into()),
            _ => Ok(()),
        }
    }
}

impl AsyncRead for Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.check_time(cx)?;
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.check_time(cx)?;
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// 接続の数と長さを抑える。TLS の握手より前に数える
#[derive(Clone)]
pub(crate) struct Limited<A> {
    pub(crate) inner: A,
    pub(crate) slots: Arc<Slots>,
    /// 1 つの接続の長さの上限
    pub(crate) time: Option<Duration>,
}

impl<A, S> Accept<TcpStream, S> for Limited<A>
where
    A: Accept<Connection, S>,
    A::Future: Send + 'static,
{
    type Stream = A::Stream;
    type Service = A::Service;
    type Future =
        Pin<Box<dyn Future<Output = io::Result<(Self::Stream, Self::Service)>> + Send + 'static>>;

    fn accept(&self, stream: TcpStream, service: S) -> Self::Future {
        let slot = stream
            .peer_addr()
            .and_then(|peer| self.slots.take(peer.ip()));
        match slot {
            Ok(slot) => {
                let connection = Connection {
                    stream,
                    end: self.time.map(|time| Box::pin(tokio::time::sleep(time))),
                    _slot: slot,
                };
                Box::pin(self.inner.accept(connection, service))
            }
            Err(e) => Box::pin(async { Err(e) }),
        }
    }
}

/// 1 つのアドレスで受ける。要求の頭を `header_timeout` のあいだに送らない相手は切る。
/// 1 つの接続で受けるのは 1 つの要求だけで、`time` を過ぎれば途中でも切る
async fn listen(
    listener: std::net::TcpListener,
    tls: Option<RustlsConfig>,
    router: Router,
    slots: Arc<Slots>,
    header_timeout: Duration,
    time: Duration,
) -> io::Result<()> {
    // HTTP/2 には、待ちっぱなしの接続を切る仕組みが無いので使わない
    let mut server = axum_server::from_tcp(listener)?
        .first_request_timeout(header_timeout)
        .http1_only();
    server
        .http_builder()
        .http1()
        .keep_alive(false)
        .header_read_timeout(header_timeout);
    let service = router.into_make_service();
    let time = Some(time);
    match tls {
        Some(tls) => {
            let inner = axum_server::tls_rustls::RustlsAcceptor::new(tls);
            server
                .acceptor(Limited { inner, slots, time })
                .serve(service)
                .await
        }
        None => {
            server
                .map(|inner| Limited { inner, slots, time })
                .serve(service)
                .await
        }
    }
}

/// `[receive]` の設定で受け続ける
pub async fn run(config: &Config) -> Result<()> {
    let Some(receive) = &config.receive else {
        bail!("受け口を使うには、設定ファイルに [receive] を書く");
    };
    let store = ReceiveStore::open(&config.receive_database()).await?;
    let tls = if receive.listen.iter().any(|l| l.tls) {
        ensure!(
            config.server.tls.is_some(),
            "https:// で待ち受けるには、設定の [server.tls] に証明書 (cert) と秘密鍵 (key) を書く"
        );
        let files = config.tls_files();
        let tls = files.load(true).await?;
        tokio::spawn(files.watch(tls.clone(), true));
        Some(tls)
    } else {
        None
    };
    let listeners = crate::web::bind(&receive.listen, tls.is_some())?;
    tracing::info!("登録したサーバーは {} 台", store.hosts().await?.len());
    tokio::spawn({
        let (store, days) = (store.clone(), receive.retention_days);
        async move {
            loop {
                match store.purge(days).await {
                    Ok(0) => {}
                    Ok(n) => tracing::info!("{days} 日を過ぎた報告 {n} 件を消した"),
                    Err(e) => tracing::error!("古い報告を消せない: {e:#}"),
                }
                tokio::time::sleep(Duration::from_secs(60 * 60)).await;
            }
        }
    });
    let router = router(store);
    let slots = Slots::new(MAX_CONNECTIONS, MAX_PER_ADDRESS);
    let mut servers = tokio::task::JoinSet::new();
    for (listener, is_tls) in listeners {
        servers.spawn(listen(
            listener,
            tls.clone().filter(|_| is_tls),
            router.clone(),
            slots.clone(),
            HEADER_TIMEOUT,
            CONNECTION_TIMEOUT,
        ));
    }
    // 保存は 1 つの文で終わり、送り直しは重複として無視するので、途中で止めても壊れない
    tokio::select! {
        done = servers.join_next() => match done {
            Some(done) => Ok(done??),
            None => Ok(()),
        },
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    async fn store() -> (tempfile::TempDir, ReceiveStore) {
        let dir = tempfile::tempdir().unwrap();
        let store = ReceiveStore::open(&dir.path().join("receive/receive.db"))
            .await
            .unwrap();
        (dir, store)
    }

    async fn put(store: &ReceiveStore, received_at: i64, body: &str) {
        sqlx::query("INSERT INTO inventory SELECT NULL, id, ?, 0, '', ?, 1, ? FROM hosts")
            .bind(received_at)
            .bind(body)
            .bind(body)
            .execute(&store.pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn export_picks_the_last_of_each_day() {
        let (dir, store) = store().await;
        store.add("web1").await.unwrap();
        let hour = 60 * 60 * 1000;
        let today = now_ms() / DAY_MS * DAY_MS;
        for day in 1..=10 {
            put(&store, today - day * DAY_MS, &format!("day{day}")).await;
        }
        // 昨日は送り直しで遅れて届き、今日は続けて何度も届いた
        put(&store, today - 5 * hour, "day1 late").await;
        put(&store, today + 1, "today").await;
        put(&store, today + 2, "newest").await;
        let out = dir.path().join("out");
        store.export(&out, Kind::Inventory).await.unwrap();
        let mut files: Vec<_> = std::fs::read_dir(out.join("web1"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files.reverse();
        let bodies: Vec<_> = files
            .iter()
            .map(|p| std::fs::read_to_string(p).unwrap())
            .collect();
        assert_eq!(
            bodies,
            [
                "newest",
                "day1 late",
                "day2",
                "day3",
                "day4",
                "day5",
                "day6",
                "day7"
            ]
        );
        for kind in [Kind::Inventory, Kind::Packages] {
            assert!(store.export(&out, kind).await.is_err(), "空でないフォルダ");
        }

        assert_eq!(store.purge(5).await.unwrap(), 6);
    }

    #[tokio::test]
    async fn a_report_in_flight_does_not_outlive_its_token() {
        let (_dir, store) = store().await;
        let report = Report {
            generated_at: 0,
            agent_version: String::new(),
            body: "{}".to_owned(),
        };
        let old = store.add("web1").await.unwrap();
        let removed = store.host_of(&old).await.unwrap().unwrap();
        store.remove("web1").await.unwrap();
        let old = store.add("web1").await.unwrap();
        let rotated = store.host_of(&old).await.unwrap().unwrap();
        assert_ne!(removed.id, rotated.id);
        let new = store.rotate("web1").await.unwrap();
        for host in [removed, rotated] {
            assert!(!store.save(host, &[0; 32], 2, &report).await.unwrap());
            assert!(!store
                .save_packages(host, &[0; 32], 2, &report)
                .await
                .unwrap());
            for kind in [Kind::Inventory, Kind::Packages] {
                store.reject(kind, host, "x").await.unwrap();
            }
        }
        let now = store.host_of(&new).await.unwrap().unwrap();
        assert!(store.save(now, &[0; 32], 2, &report).await.unwrap());
        let status = &store.hosts().await.unwrap()[0];
        assert_eq!((status.reports, status.inventory.last_error_at), (1, None));
        assert_eq!(status.packages.last_error_at, None);
    }

    #[tokio::test]
    async fn a_refusal_after_the_last_report_is_always_kept() {
        let (_dir, store) = store().await;
        let token = store.add("web1").await.unwrap();
        let host = store.host_of(&token).await.unwrap().unwrap();
        let report = Report {
            generated_at: 0,
            agent_version: String::new(),
            body: "{}".to_owned(),
        };
        for kind in [Kind::Inventory, Kind::Packages] {
            let rejected = async || {
                let host = store.hosts().await.unwrap().remove(0);
                host.arrival(kind).rejected().is_some()
            };
            store.reject(kind, host, "x").await.unwrap();
            assert!(rejected().await);
            tokio::time::sleep(Duration::from_millis(5)).await;
            match kind {
                Kind::Inventory => put(&store, now_ms(), "{}").await,
                Kind::Packages => {
                    let saved = store.save_packages(host, &[0; 32], 2, &report).await;
                    assert!(saved.unwrap());
                }
            }
            assert!(!rejected().await);
            tokio::time::sleep(Duration::from_millis(5)).await;
            store.reject(kind, host, "x").await.unwrap();
            assert!(rejected().await);
        }
    }

    /// 前の版 (0.5.0) に戻しても開け、また新しくしても読める
    #[tokio::test]
    async fn the_packages_table_does_not_raise_the_version() {
        let (dir, store) = store().await;
        let token = store.add("web1").await.unwrap();
        let host = store.host_of(&token).await.unwrap().unwrap();
        store.reject(Kind::Packages, host, "x").await.unwrap();
        let path = dir.path().join("receive/receive.db");
        drop(store);
        let old = crate::store::open_pool(&path, &MIGRATIONS[..1], true)
            .await
            .unwrap();
        sqlx::query("DELETE FROM hosts")
            .execute(&old)
            .await
            .unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM packages")
            .fetch_one(&old)
            .await
            .unwrap();
        assert_eq!(left, 0, "前の版で登録を消しても、報告は残らない");
        old.close().await;
        ReceiveStore::open(&path).await.unwrap();
    }

    #[tokio::test]
    async fn the_daily_amount_of_packages_starts_over() {
        let (_dir, store) = store().await;
        let token = store.add("web1").await.unwrap();
        let host = store.host_of(&token).await.unwrap().unwrap();
        let report = Report {
            generated_at: 0,
            agent_version: String::new(),
            body: "{}".to_owned(),
        };
        for n in 0..3 {
            store
                .save_packages(host, &[n; 32], 100, &report)
                .await
                .unwrap();
        }
        assert_eq!(store.packages_used(host.id).await.unwrap(), 300);
        sqlx::query("UPDATE packages SET window_at = window_at - ?")
            .bind(DAY_MS)
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(store.packages_used(host.id).await.unwrap(), 0);
        store
            .save_packages(host, &[9; 32], 100, &report)
            .await
            .unwrap();
        assert_eq!(store.packages_used(host.id).await.unwrap(), 100);

        // 期限を過ぎたら消える
        assert_eq!(store.purge(1).await.unwrap(), 0);
        sqlx::query("UPDATE packages SET received_at = received_at - ?")
            .bind(2 * DAY_MS)
            .execute(&store.pool)
            .await
            .unwrap();
        assert_eq!(store.purge(1).await.unwrap(), 1);
    }

    #[tokio::test]
    async fn one_report_at_a_time_and_a_limit_per_minute() {
        let hosts = Arc::default();
        let daily = (1, Kind::Inventory);
        let first = Busy::start(&hosts, daily).unwrap();
        assert!(Busy::start(&hosts, daily).is_none());
        for other in [(2, Kind::Inventory), (1, Kind::Packages)] {
            assert!(Busy::start(&hosts, other).is_some(), "ほかは待たせない");
        }
        drop(first);
        for _ in 2..MAX_PER_MINUTE {
            drop(Busy::start(&hosts, daily).unwrap());
        }
        assert!(Busy::start(&hosts, daily).is_none());
    }

    async fn serve(slots: &Arc<Slots>, header: Duration, time: Duration) -> std::net::SocketAddr {
        let (_dir, store) = store().await;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let slots = slots.clone();
        tokio::spawn(async move {
            let _dir = _dir;
            listen(listener, None, router(store), slots, header, time).await
        });
        addr
    }

    /// 切られるまでに届いたもの
    async fn rest(mut stream: TcpStream) -> String {
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut out))
            .await
            .expect("切られない")
            .ok();
        String::from_utf8(out).unwrap()
    }

    async fn ask(addr: std::net::SocketAddr) -> String {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        // 2 つ続けて送っても、答えるのは 1 つだけ
        let request = b"GET / HTTP/1.1\r\nhost: x\r\n\r\n".repeat(2);
        stream.write_all(&request).await.ok();
        rest(stream).await
    }

    #[tokio::test]
    async fn one_address_cannot_hold_the_connections() {
        let (short, long) = (Duration::from_millis(300), Duration::from_secs(60));
        // 何も送らない相手は header で、頭だけ送って本文を送らない相手は time で切る
        for (header, time) in [(short, long), (long, short)] {
            let slots = Slots::new(64, 1);
            let addr = serve(&slots, header, time).await;
            let idle = TcpStream::connect(addr).await.unwrap();
            while slots.used.lock().unwrap().by_address.is_empty() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert_eq!(ask(addr).await, "", "枠は 1 つ");
            rest(idle).await;
            let answer = ask(addr).await;
            assert!(answer.starts_with("HTTP/1.1 404"), "{answer}");
            assert_eq!(answer.matches("HTTP/1.1").count(), 1, "{answer}");
            assert!(slots.used.lock().unwrap().by_address.is_empty());
        }
    }

    #[test]
    fn counts_connections_by_address() {
        let slots = Slots::new(3, 2);
        let take = |ip: &str| slots.take(ip.parse().unwrap());
        let first = take("2001:db8::1").unwrap();
        let _second = take("2001:db8::ffff").unwrap();
        assert!(take("2001:db8::2").is_err(), "同じ /64");
        let _third = take("192.0.2.1").unwrap();
        assert!(take("192.0.2.2").is_err(), "全部で 3 つまで");
        drop(first);
        let _mapped = take("::ffff:192.0.2.1").unwrap();
        assert!(take("192.0.2.1").is_err());
    }

    #[tokio::test]
    async fn removed_reports_leave_the_file() {
        let (dir, store) = store().await;
        store.add("web1").await.unwrap();
        for n in 0..4 {
            put(&store, n, &format!("{n}{}", "SECRETMARK".repeat(50_000))).await;
        }
        let files = || {
            let mut all = Vec::new();
            for entry in std::fs::read_dir(&store.dir).unwrap() {
                all.extend(std::fs::read(entry.unwrap().path()).unwrap());
            }
            all
        };
        assert!(files().len() > 2_000_000);
        store.remove("web1").await.unwrap();
        let left = files();
        assert!(left.len() < 200_000, "{}", left.len());
        assert!(!left.windows(10).any(|w| w == b"SECRETMARK"));
        drop(dir);
    }
}
