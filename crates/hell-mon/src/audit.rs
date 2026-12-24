//! 毎日の監査 (hell-audit の `tools/daily-audit.sh`) が止まっていないかを見る。
//!
//! 監査が最後まで動くと、監査ツールが終わった時刻を小さなファイルに書く。それが古ければ、
//! 画面と MCP で知らせる。監査が動かなければ通知も出ないので、別に動いている hell-mon が見る。
//! 監査の中身 (所見) は、ここでは読まない ([`crate::findings`])。

use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;

const MAX_FILE: u64 = 4096;
/// これより先の時刻は信じない。時計が戻ったあと、ずっと新しく見えてしまう
const MAX_FUTURE: Duration = Duration::minutes(10);

/// 見るファイルと、止まったとみなすまでの時間
#[derive(Debug, Clone)]
pub struct AuditWatch {
    pub last_run: PathBuf,
    pub max_age_hours: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuditState {
    /// 決めた時間の内に終わっている
    Ok,
    /// 最後に終わってから、決めた時間を過ぎた
    Stale,
    /// ファイルが無い (まだ 1 度も終わっていないか、場所が違う)
    Missing,
    /// ファイルを読めないか、中身がおかしい
    Unreadable,
}

/// 毎日の監査の状態
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct AuditStatus {
    pub state: AuditState,
    /// 最後に最後まで動いた時刻 (UTC、RFC 3339)
    pub finished_at: Option<String>,
    pub max_age_hours: u32,
    /// 知らせる文。`ok` なら null
    pub message: Option<String>,
}

#[derive(Deserialize)]
struct LastRun {
    #[serde(with = "time::serde::rfc3339")]
    finished_at: OffsetDateTime,
}

impl AuditWatch {
    /// 呼ばれるたびにファイルを読む。読めないことも、止まっていることと同じく知らせる
    pub fn status(&self, now: OffsetDateTime) -> AuditStatus {
        let (state, at, message) = match read(&self.last_run) {
            Ok(Some(at)) if at - now > MAX_FUTURE => (
                AuditState::Unreadable,
                Some(at),
                Some("毎日の監査の、終わった時刻が先になっている。時計を確かめること".to_owned()),
            ),
            Ok(Some(at)) if now - at > Duration::hours(self.max_age_hours.into()) => (
                AuditState::Stale,
                Some(at),
                Some(format!(
                    "毎日の監査が止まっている。最後に終わったのは {} 時間前 (上限 {} 時間)",
                    (now - at).whole_hours(),
                    self.max_age_hours
                )),
            ),
            Ok(Some(at)) => (AuditState::Ok, Some(at), None),
            Ok(None) => (
                AuditState::Missing,
                None,
                Some("毎日の監査がまだ 1 度も終わっていない".to_owned()),
            ),
            Err(reason) => (
                AuditState::Unreadable,
                None,
                Some(format!("毎日の監査が動いているか確かめられない: {reason}")),
            ),
        };
        AuditStatus {
            state,
            finished_at: at.and_then(|at| at.to_offset(time::UtcOffset::UTC).format(&Rfc3339).ok()),
            max_age_hours: self.max_age_hours,
            message,
        }
    }
}

/// ファイルの中の時刻。ファイルが無ければ `None`。パスは画面に出さない
fn read(path: &Path) -> Result<Option<OffsetDateTime>, &'static str> {
    // 開く前に確かめる。名前付きパイプを開くと、画面の要求が止まる
    match std::fs::metadata(path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err("last_run がファイルでない"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("last_run を読む権限が無い"),
    }
    let mut data = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_FILE).read_to_end(&mut data))
        .map_err(|_| "last_run を読めない")?;
    serde_json::from_slice::<LastRun>(&data)
        .map(|r| Some(r.finished_at))
        .map_err(|_| "last_run の中身が読めない")
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn warns_when_the_last_run_is_old_missing_or_wrong() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("last-run.json");
        let watch = AuditWatch {
            last_run: file.clone(),
            max_age_hours: 36,
        };
        let done = datetime!(2026-12-20 06:30 UTC);
        let state = |now| watch.status(now).state;
        assert_eq!(state(done), AuditState::Missing);

        std::fs::write(&file, "{\"finished_at\":\"2026-12-20T06:30:00Z\"}\n").unwrap();
        let ok = watch.status(done + Duration::hours(36));
        assert_eq!((ok.state, ok.message), (AuditState::Ok, None));
        assert_eq!(ok.finished_at.as_deref(), Some("2026-12-20T06:30:00Z"));
        let old = watch.status(done + Duration::hours(37));
        assert_eq!(old.state, AuditState::Stale);
        assert!(old.message.unwrap().contains("37 時間前 (上限 36 時間)"));
        assert_eq!(state(done - Duration::minutes(10)), AuditState::Ok);
        assert_eq!(state(done - Duration::minutes(11)), AuditState::Unreadable);

        for bad in ["", "{}", "{\"finished_at\":\"昨日\"}"] {
            std::fs::write(&file, bad).unwrap();
            assert_eq!(state(done), AuditState::Unreadable, "{bad}");
        }
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        let wrong = watch.status(done);
        assert_eq!(wrong.state, AuditState::Unreadable);
        assert!(!wrong.message.unwrap().contains("last-run.json"));
    }
}
