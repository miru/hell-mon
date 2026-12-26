//! 保存先。本体は [`EventStore`] 越しに使うので、量が増えたら別の実装に差し替えられる。

use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

use anyhow::{ensure, Context, Result};
use hell_mon_core::LogEvent;
use sqlx::sqlite::{
    SqliteAutoVacuum, SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};
use sqlx::{AssertSqlSafe, SqlitePool};
use time::OffsetDateTime;

/// 解析できなかった行
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFailure {
    /// 失敗したパーサーの id。外枠で失敗したときは `envelope`
    pub parser: String,
    pub reason: String,
    pub raw: String,
}

/// 1 つのファイルから読んだひとまとまり。イベント、失敗した行、読み終えた位置を一度に確定する。
#[derive(Debug, Clone, Default)]
pub struct Batch {
    pub pipeline: String,
    /// ファイルのキー (`2026/12/02/kernel.log`)
    pub file: String,
    /// このまとまりの直後のバイト位置
    pub offset: u64,
    pub events: Vec<LogEvent>,
    pub failures: Vec<ParseFailure>,
}

#[allow(async_fn_in_trait)]
pub trait EventStore {
    /// そのファイルをどこまで読んだか
    async fn checkpoint(&self, pipeline: &str, file: &str) -> Result<Option<u64>>;
    /// まとまりを 1 トランザクションで書く。イベント、集計、読んだ位置が食い違わない
    async fn commit(&self, batch: &Batch) -> Result<()>;
}

/// スキーマの版ごとの変更。末尾に足していく (`PRAGMA user_version` で適用済みを覚える)
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE events (
    id        INTEGER PRIMARY KEY,
    ts        INTEGER NOT NULL,   -- ログ本来の時刻。UNIX 時刻のミリ秒 (UTC)
    source    TEXT NOT NULL,      -- パイプライン名
    kind      TEXT NOT NULL,      -- パーサー id
    action    TEXT,
    severity  TEXT NOT NULL,
    host      TEXT,
    src_ip    TEXT,
    src_port  INTEGER,
    dst_ip    TEXT,
    dst_port  INTEGER,
    proto     TEXT,
    attrs     TEXT NOT NULL,      -- 形式固有の項目 (JSON)
    raw       TEXT NOT NULL       -- 生の行
);
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_kind_ts ON events (kind, ts);
CREATE INDEX events_action_ts ON events (action, ts);
CREATE INDEX events_src_ip_ts ON events (src_ip, ts);
CREATE INDEX events_dst_port_ts ON events (dst_port, ts);

-- 事前集計。bucket は区間の始まり (UNIX 時刻の秒)。値が無い項目は '' と -1 で表す
CREATE TABLE rollup_1m (
    bucket INTEGER NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, src_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;
CREATE TABLE rollup_1h (
    bucket INTEGER NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, src_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;
CREATE TABLE rollup_1d (
    bucket INTEGER NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL, src_ip TEXT NOT NULL,
    dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;

CREATE TABLE parse_errors (
    id          INTEGER PRIMARY KEY,
    recorded_at INTEGER NOT NULL,  -- 取り込んだ時刻。UNIX 時刻のミリ秒
    source      TEXT NOT NULL,
    file        TEXT NOT NULL,
    parser      TEXT NOT NULL,
    reason      TEXT NOT NULL,
    raw         TEXT NOT NULL
);
CREATE INDEX parse_errors_recorded_at ON parse_errors (recorded_at);

CREATE TABLE checkpoints (
    pipeline   TEXT NOT NULL,
    file       TEXT NOT NULL,
    offset     INTEGER NOT NULL,   -- 読み終えたバイト位置
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (pipeline, file)
) WITHOUT ROWID;
"#,
    r#"
-- VirusTotal で引いた送信元アドレスの評判
CREATE TABLE ip_reputation (
    ip         TEXT PRIMARY KEY,
    level      TEXT,               -- red / yellow / green。VirusTotal に記録が無ければ NULL
    checked_at INTEGER NOT NULL    -- 問い合わせた時刻。UNIX 時刻のミリ秒
) WITHOUT ROWID;

-- VirusTotal に問い合わせた時刻 (UNIX 時刻のミリ秒)。回数の上限を守るために数える
CREATE TABLE vt_requests (ts INTEGER NOT NULL);
CREATE INDEX vt_requests_ts ON vt_requests (ts);
"#,
    r#"
-- 画面にログインするユーザー。グループは後で足す (users.id を参照する表を作る)
CREATE TABLE users (
    id            INTEGER PRIMARY KEY,
    name          TEXT NOT NULL UNIQUE,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'viewer')),
    password_hash TEXT,                -- Argon2id の PHC 文字列。NULL ならパスワードではログインできない
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,    -- UNIX 時刻の秒
    last_login_at INTEGER
);

-- 画面のセッション。id そのものは持たず、SHA-256 だけを残す
CREATE TABLE sessions (
    id_hash      BLOB PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX sessions_user ON sessions (user_id);

-- API と MCP のトークン。ユーザーごとに持つ。トークンそのものは持たず、SHA-256 だけを残す
CREATE TABLE api_tokens (
    id           INTEGER PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    hash         BLOB NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    last_used_at INTEGER,
    UNIQUE (user_id, name)
);
"#,
    r#"
-- 事前集計にホストを足す (複数のサーバーのログを、サーバーごとに速く数えるため)。
-- 主キーが変わるので表を作り直し、events から数え直す (events は消さないので、数え直せば元と同じになる)
DROP TABLE rollup_1m;
DROP TABLE rollup_1h;
DROP TABLE rollup_1d;
CREATE TABLE rollup_1m (
    bucket INTEGER NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL,
    src_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, host, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;
CREATE TABLE rollup_1h (
    bucket INTEGER NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL,
    src_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, host, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;
CREATE TABLE rollup_1d (
    bucket INTEGER NOT NULL, host TEXT NOT NULL, kind TEXT NOT NULL, action TEXT NOT NULL,
    src_ip TEXT NOT NULL, dst_port INTEGER NOT NULL, proto TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY (bucket, host, kind, action, src_ip, dst_port, proto)
) WITHOUT ROWID;
INSERT INTO rollup_1m
    SELECT (ts / 1000) - ((ts / 1000) % 60), COALESCE(host, ''), kind, COALESCE(action, ''),
           COALESCE(src_ip, ''), COALESCE(dst_port, -1), COALESCE(proto, ''), COUNT(*)
    FROM events GROUP BY 1, 2, 3, 4, 5, 6, 7;
INSERT INTO rollup_1h
    SELECT bucket - (bucket % 3600), host, kind, action, src_ip, dst_port, proto, SUM(count)
    FROM rollup_1m GROUP BY 1, 2, 3, 4, 5, 6, 7;
INSERT INTO rollup_1d
    SELECT bucket - (bucket % 86400), host, kind, action, src_ip, dst_port, proto, SUM(count)
    FROM rollup_1h GROUP BY 1, 2, 3, 4, 5, 6, 7;
CREATE INDEX events_host_ts ON events (host, ts);
"#,
    r#"
-- 画面から命じた手動の遮断と解除。書いたら消さない (誰が、いつ、なぜ遮断し、解除したかの記録)。
-- ordered_by は名前で残す。ユーザーを消しても記録は残る
CREATE TABLE block_orders (
    id         INTEGER PRIMARY KEY,
    action     TEXT NOT NULL CHECK (action IN ('block', 'unblock', 'release')),
    host       TEXT NOT NULL,          -- ログのホスト名
    target     TEXT NOT NULL,          -- 203.0.113.5/32 のように、いつも長さを付ける
    seconds    INTEGER,                -- 遮断か、自動遮断から外しておく長さ。unblock では NULL
    note       TEXT NOT NULL,
    ordered_by TEXT NOT NULL,
    ordered_at INTEGER NOT NULL,       -- UNIX 時刻のミリ秒
    state      TEXT NOT NULL CHECK (state IN ('sending', 'done', 'not_found', 'failed', 'unknown')),
    code       TEXT,                   -- うまくいかなかった理由の符号
    done_at    INTEGER                 -- 答えを受けた時刻。UNIX 時刻のミリ秒
);
CREATE INDEX block_orders_ordered_at ON block_orders (ordered_at);
"#,
];

/// 事前集計の表と、区間の長さ (秒)
const ROLLUPS: &[(&str, i64)] = &[("rollup_1m", 60), ("rollup_1h", 3600), ("rollup_1d", 86400)];

/// 事前集計の 1 行を決めるキー。値が無い項目は '' と -1
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct RollupKey<'a> {
    /// `ROLLUPS` の番号
    table: usize,
    /// 区間の始まり (UNIX 時刻の秒)
    bucket: i64,
    host: &'a str,
    kind: &'a str,
    action: &'a str,
    src_ip: String,
    dst_port: i64,
    proto: &'a str,
}

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pool: SqlitePool,
}

impl SqliteStore {
    /// ファイルを開く (無ければ作る)。スキーマが古ければ新しくする。
    /// 新しく作るファイルは、持ち主だけが読める (ログの中身と、パスワードのハッシュが入る)
    pub async fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .with_context(|| format!("{} を作れない", dir.display()))?;
        }
        crate::receive::private_file(path, None)?;
        #[cfg(unix)]
        if std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(path)?.permissions()) & 0o007
            != 0
        {
            tracing::warn!(
                "データベース {} は、このマシンのほかのユーザーからも読める。chmod o-rwx で閉じる",
                path.display()
            );
        }
        Ok(SqliteStore {
            pool: open_pool(path, MIGRATIONS, false).await?,
        })
    }

    pub fn pool(&self) -> &SqlitePool {
        &self.pool
    }
}

/// ファイルを開き (無ければ作り)、`migrations` の版まで新しくする。版は `user_version` に入る。
/// `erase` なら、消した行の中身をファイルに残さず、[`shrink`] で場所も返せるように作る
pub(crate) async fn open_pool(
    path: &Path,
    migrations: &[&'static str],
    erase: bool,
) -> Result<SqlitePool> {
    let mut options = SqliteConnectOptions::from_str("sqlite:")?
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true);
    if erase {
        options = options
            .auto_vacuum(SqliteAutoVacuum::Incremental)
            .pragma("secure_delete", "ON");
    }
    let pool = SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(options)
        .await
        .with_context(|| format!("データベース {} を開けない", path.display()))?;
    let mut tx = pool.begin().await?;
    let current: i64 = sqlx::query_scalar("PRAGMA user_version")
        .fetch_one(&mut *tx)
        .await?;
    // 古い hell-mon で開いて、版の数字だけを巻き戻さない
    ensure!(
        current as usize <= migrations.len(),
        "データベース {} は、新しい版の hell-mon が作ったもの",
        path.display()
    );
    for (i, sql) in migrations.iter().enumerate().skip(current as usize) {
        sqlx::raw_sql(*sql)
            .execute(&mut *tx)
            .await
            .with_context(|| format!("スキーマの版 {} への変更に失敗", i + 1))?;
    }
    // PRAGMA は値を束縛できない。migrations の長さなので文字列に埋めてよい
    sqlx::raw_sql(AssertSqlSafe(format!(
        "PRAGMA user_version = {}",
        migrations.len()
    )))
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(pool)
}

/// 消して空いた場所をディスクに返す。`erase` で作ったデータベースだけ
pub(crate) async fn shrink(pool: &SqlitePool) -> Result<()> {
    for sql in [
        "PRAGMA incremental_vacuum",
        "PRAGMA wal_checkpoint(TRUNCATE)",
    ] {
        sqlx::raw_sql(sql).execute(pool).await?;
    }
    Ok(())
}

impl EventStore for SqliteStore {
    async fn checkpoint(&self, pipeline: &str, file: &str) -> Result<Option<u64>> {
        let offset: Option<i64> =
            sqlx::query_scalar("SELECT offset FROM checkpoints WHERE pipeline = ? AND file = ?")
                .bind(pipeline)
                .bind(file)
                .fetch_optional(&self.pool)
                .await?;
        Ok(offset.map(|o| o as u64))
    }

    async fn commit(&self, batch: &Batch) -> Result<()> {
        let now = unix_millis(OffsetDateTime::now_utc());
        let mut tx = self.pool.begin().await?;

        let mut rollups: HashMap<RollupKey<'_>, i64> = HashMap::new();

        for ev in &batch.events {
            let src_ip = ev.src_ip.map(|ip| ip.to_string());
            sqlx::query(
                "INSERT INTO events (ts, source, kind, action, severity, host, src_ip, src_port, \
                 dst_ip, dst_port, proto, attrs, raw) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(unix_millis(ev.ts))
            .bind(&ev.source)
            .bind(&ev.kind)
            .bind(&ev.action)
            .bind(ev.severity.as_str())
            .bind(&ev.host)
            .bind(&src_ip)
            .bind(ev.src_port)
            .bind(ev.dst_ip.map(|ip| ip.to_string()))
            .bind(ev.dst_port)
            .bind(&ev.proto)
            .bind(serde_json::to_string(&ev.attrs)?)
            .bind(&ev.raw)
            .execute(&mut *tx)
            .await?;

            let secs = ev.ts.unix_timestamp();
            for (table, &(_, width)) in ROLLUPS.iter().enumerate() {
                let key = RollupKey {
                    table,
                    bucket: secs.div_euclid(width) * width,
                    host: ev.host.as_deref().unwrap_or(""),
                    kind: &ev.kind,
                    action: ev.action.as_deref().unwrap_or(""),
                    src_ip: src_ip.clone().unwrap_or_default(),
                    dst_port: ev.dst_port.map_or(-1, i64::from),
                    proto: ev.proto.as_deref().unwrap_or(""),
                };
                *rollups.entry(key).or_default() += 1;
            }
        }

        for (key, count) in rollups {
            // 表の名前は ROLLUPS の定数なので文字列に埋めてよい
            let sql = format!(
                "INSERT INTO {} (bucket, host, kind, action, src_ip, dst_port, proto, count) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?) \
                 ON CONFLICT (bucket, host, kind, action, src_ip, dst_port, proto) \
                 DO UPDATE SET count = count + excluded.count",
                ROLLUPS[key.table].0
            );
            sqlx::query(AssertSqlSafe(sql))
                .bind(key.bucket)
                .bind(key.host)
                .bind(key.kind)
                .bind(key.action)
                .bind(key.src_ip)
                .bind(key.dst_port)
                .bind(key.proto)
                .bind(count)
                .execute(&mut *tx)
                .await?;
        }

        for f in &batch.failures {
            sqlx::query(
                "INSERT INTO parse_errors (recorded_at, source, file, parser, reason, raw) \
                 VALUES (?, ?, ?, ?, ?, ?)",
            )
            .bind(now)
            .bind(&batch.pipeline)
            .bind(&batch.file)
            .bind(&f.parser)
            .bind(&f.reason)
            .bind(&f.raw)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query(
            "INSERT INTO checkpoints (pipeline, file, offset, updated_at) VALUES (?, ?, ?, ?) \
             ON CONFLICT (pipeline, file) DO UPDATE SET offset = excluded.offset, \
             updated_at = excluded.updated_at",
        )
        .bind(&batch.pipeline)
        .bind(&batch.file)
        .bind(batch.offset as i64)
        .bind(now)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }
}

fn unix_millis(ts: OffsetDateTime) -> i64 {
    (ts.unix_timestamp_nanos() / 1_000_000) as i64
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    /// ログの中身と、パスワードのハッシュが入っている
    #[tokio::test]
    async fn a_new_database_is_readable_only_by_its_owner() {
        let dir = tempfile::tempdir().unwrap();
        let _store = SqliteStore::open(&dir.path().join("data/hell-mon.db"))
            .await
            .unwrap();
        let mut files = 0;
        for entry in std::fs::read_dir(dir.path().join("data")).unwrap() {
            let entry = entry.unwrap();
            let mode = entry.metadata().unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{:?} {mode:o}", entry.file_name());
            files += 1;
        }
        assert!(files >= 1);
    }

    /// バイナリに埋め込まれる SQLite は、CVE-2026-119375 が直った 3.54.0 以上
    /// (それより前は、細工された -wal と一緒に開くと、プロセスのメモリの中身が問い合わせの結果に混ざる)
    #[tokio::test]
    async fn the_bundled_sqlite_has_the_wal_page_size_fix() {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("hell-mon.db"))
            .await
            .unwrap();
        let version: String = sqlx::query_scalar("SELECT sqlite_version()")
            .fetch_one(store.pool())
            .await
            .unwrap();
        let parts: Vec<u32> = version.split('.').map(|n| n.parse().unwrap()).collect();
        assert!(parts >= vec![3, 54, 0], "SQLite {version}");
    }
}
