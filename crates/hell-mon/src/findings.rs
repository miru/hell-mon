//! 毎日の監査 (hell-audit) の結果を読む。
//!
//! 監査の毎日の流れ (`tools/daily-audit.sh`) は、`<HELL_AUDIT_HOME>/out/<日付>/summary.json` に
//! 全サーバーの問題を書く。AI の見立ての入ったレポートは、あとから同じフォルダの
//! `report-ai.md` に入る。それを読むだけで、データベースには入れない。
//!
//! 問題の一覧は、サーバーの弱い所の一覧でもある。渡す相手は [`AuditReports::may_read`] で決める。
//! 文の中には、監査されるサーバーから来た文字列が入っている。秘密らしい所を隠し、ほかは
//! そのまま返すので、出す側で文字としてだけ扱う。

use std::fs;
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

use hell_mon_core::redact::redact_known;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::macros::format_description;
use time::{Date, OffsetDateTime, UtcOffset};
use utoipa::ToSchema;

use crate::auth::Principal;
use crate::report::{self, ReportBlock};

/// 読む要約の形の版。hell-audit は、形を変えるときにこの番号を上げる
const SCHEMA: u32 = 1;
/// これより大きいファイルは読まない
const MAX_FILE: u64 = 16 * 1024 * 1024;
/// これより大きいレポートは読まない
const MAX_REPORT: u64 = 4 * 1024 * 1024;
/// AI の見立ての入ったレポート
const REPORT: &str = "report-ai.md";
/// 選べる日付の数の上限 (新しい順)
const MAX_DATES: usize = 400;

/// 監査の結果が入っているフォルダ
#[derive(Debug, Clone)]
pub struct AuditReports {
    pub out: PathBuf,
    /// 管理者のほかに読めるユーザーの名前
    pub readers: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuditSeverity {
    Info,
    Warning,
    Critical,
}

impl AuditSeverity {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "info" => Some(AuditSeverity::Info),
            "warning" => Some(AuditSeverity::Warning),
            "critical" => Some(AuditSeverity::Critical),
            _ => None,
        }
    }
}

/// サーバーの状態。いちばん重い問題で決まる
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuditHostState {
    Ok,
    Warning,
    Critical,
}

/// 前の日と比べて
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum AuditChange {
    New,
    Continuing,
}

/// 分かったうえで受け入れている問題の記録
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Acknowledged {
    /// もとの重さ
    pub severity: AuditSeverity,
    pub reason: String,
    /// この日を過ぎると、もとの重さに戻る
    pub until: String,
}

/// 監査で見つかった問題
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct Finding {
    /// 日をまたいで同じ問題を指す名前
    pub id: String,
    /// 見つけたモジュール (`packages`、`sshd` など)
    pub module: String,
    /// 問題の種類
    pub code: String,
    pub severity: AuditSeverity,
    /// 何の問題か (パッケージ、ファイル、ポートなど)
    pub subject: String,
    pub message: String,
    /// `new` (前の日には無かった) か `continuing`。比べる日が無ければ null
    #[serde(default)]
    pub change: Option<AuditChange>,
    /// 受け入れている問題なら、その記録
    #[serde(default)]
    pub acknowledged: Option<Acknowledged>,
}

/// 1 台のサーバーの結果
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
pub struct AuditHost {
    pub name: String,
    pub state: AuditHostState,
    #[serde(default)]
    pub os: Option<String>,
    /// 最後に報告が届いた時刻 (UTC、RFC 3339)
    #[serde(default)]
    pub last_report: Option<String>,
    /// 脆弱性を照らし合わせた時刻 (UTC、RFC 3339)
    #[serde(default)]
    pub cve_checked_at: Option<String>,
    /// 重い順
    pub findings: Vec<Finding>,
    /// 前の日にあって、無くなった問題
    #[serde(default)]
    pub resolved: Vec<Finding>,
}

/// 1 日分の監査の結果
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AuditFindings {
    /// 結果のある日付 (UTC、新しい順)
    pub dates: Vec<String>,
    /// この結果の日付。結果が 1 つも無ければ null
    pub date: Option<String>,
    /// 結果を作った時刻 (UTC、RFC 3339)
    pub generated_at: Option<String>,
    pub hosts: Vec<AuditHost>,
    /// 結果を出せないときに、その理由。出せていれば null
    pub message: Option<String>,
}

/// 1 日分の、AI の見立ての入ったレポート
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, ToSchema)]
pub struct AuditReport {
    /// レポートのある日付 (UTC、新しい順)
    pub dates: Vec<String>,
    /// このレポートの日付。監査の結果が 1 つも無ければ null
    pub date: Option<String>,
    /// AI の見立て。AI が書いた意見で、問題の重さは決まった規則で判定したもの
    pub opinion: Vec<ReportBlock>,
    /// レポートのほかの部分 (全体の表、何台かに共通する問題、サーバーごとの問題と推移)
    pub rest: Vec<ReportBlock>,
    /// 見立てを出せないときに、その理由。出せていれば null
    pub message: Option<String>,
}

/// 指定の日付の誤り
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DateError {
    /// 日付の形でない
    Malformed,
    /// その日の結果が無い
    NotFound,
}

impl std::fmt::Display for DateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            DateError::Malformed => "date は 2026-12-02 の形で書く",
            DateError::NotFound => "その日の監査の結果は無い",
        })
    }
}

#[derive(Deserialize)]
struct Version {
    schema: u32,
}

#[derive(Deserialize)]
struct Summary {
    generated_at: String,
    hosts: Vec<AuditHost>,
}

/// 結果のある日付 (新しい順) と、選んだ日。選べる日が無ければ、その理由
type Day = Result<(Vec<String>, String), &'static str>;

impl AuditReports {
    /// 監査の結果とレポートを読んでよいか。管理者と、設定に名前のあるユーザーに見せる。
    /// `None` は、ユーザーが 1 人もおらず、認証なしで動いているとき (このマシンの中からしか届かない)
    pub fn may_read(&self, who: Option<&Principal>) -> bool {
        who.is_none_or(|w| w.is_admin() || self.readers.contains(&w.name))
    }

    /// `date` の日の結果。省くと、いちばん新しい日。呼ばれるたびにファイルを読む。
    /// 読めなければ `message` に理由を入れる。パスは出さない
    pub fn read(&self, date: Option<&str>) -> Result<AuditFindings, DateError> {
        let (dates, date) = match self.day(date)? {
            Ok(day) => day,
            Err(message) => {
                return Ok(AuditFindings {
                    message: Some(message.into()),
                    ..AuditFindings::default()
                })
            }
        };
        let (generated_at, hosts, message) = match read(&self.out.join(&date)) {
            Ok(summary) => (utc(&summary.generated_at), summary.hosts, None),
            Err(reason) => (None, Vec::new(), Some(reason.to_owned())),
        };
        Ok(AuditFindings {
            dates,
            date: Some(date),
            generated_at,
            hosts: hosts.into_iter().map(clean_host).collect(),
            message,
        })
    }

    /// `date` の日の、AI の見立ての入ったレポート。日付の選び方と読み方は [`AuditReports::read`] と同じ
    pub fn report(&self, date: Option<&str>) -> Result<AuditReport, DateError> {
        let (mut dates, date) = match self.day(date)? {
            Ok(day) => day,
            Err(message) => {
                return Ok(AuditReport {
                    message: Some(message.into()),
                    ..AuditReport::default()
                })
            }
        };
        dates.retain(|d| is_plain_file(&self.out.join(d).join(REPORT)));
        let read = if dates.contains(&date) {
            read_report(&self.out.join(&date).join(REPORT))
        } else {
            Err("この日の AI の見立てはまだ無い")
        };
        let (report, message) = match read {
            Ok(r) if r.opinion.is_empty() => (r, Some("この日のレポートに AI の見立てが無い")),
            Ok(r) => (r, None),
            Err(reason) => (report::Report::default(), Some(reason)),
        };
        Ok(AuditReport {
            dates,
            date: Some(date),
            opinion: report.opinion,
            rest: report.rest,
            message: message.map(Into::into),
        })
    }

    /// 読む日を決める。`date` を省くと、結果のあるいちばん新しい日
    fn day(&self, date: Option<&str>) -> Result<Day, DateError> {
        if date.is_some_and(|d| !is_date(d)) {
            return Err(DateError::Malformed);
        }
        let dates = match dates(&self.out) {
            Ok(dates) => dates,
            Err(message) if date.is_none() => return Ok(Err(message)),
            Err(_) => return Err(DateError::NotFound),
        };
        let date = match date {
            Some(d) if dates.iter().any(|have| have == d) => d.to_owned(),
            Some(_) => return Err(DateError::NotFound),
            None => match dates.first() {
                Some(newest) => newest.clone(),
                None => return Ok(Err("監査の結果がまだ無い")),
            },
        };
        Ok(Ok((dates, date)))
    }
}

/// `2026-12-02` の形の、ある日付か。フォルダの名前にするので、ほかの文字は通さない
fn is_date(text: &str) -> bool {
    text.len() == 10
        && text.is_ascii()
        && Date::parse(text, format_description!("[year]-[month]-[day]")).is_ok()
}

/// 結果のある日付。新しい順
fn dates(out: &Path) -> Result<Vec<String>, &'static str> {
    let entries = match fs::read_dir(out) {
        Ok(entries) => entries,
        Err(e) if e.kind() == ErrorKind::NotFound => return Err("監査の結果のフォルダが無い"),
        Err(_) => return Err("監査の結果のフォルダを読めない"),
    };
    let mut names: Vec<String> = entries
        .flatten()
        // リンクはたどらない
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter_map(|e| e.file_name().into_string().ok())
        .filter(|name| is_date(name))
        .collect();
    names.sort_unstable_by(|a, b| b.cmp(a));
    // 監査の途中は、フォルダだけがあって結果がまだ無い
    Ok(names
        .into_iter()
        .filter(|name| is_plain_file(&out.join(name).join("summary.json")))
        .take(MAX_DATES)
        .collect())
}

/// 通常のファイルか。名前付きパイプを開くと要求が止まり、リンクはフォルダの外を指せる
fn is_plain_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file())
}

/// 通常のファイルを `max` バイトまで読む
fn read_file(path: &Path, max: u64) -> Result<Vec<u8>, &'static str> {
    if !is_plain_file(path) {
        return Err("監査の結果のファイルが無い");
    }
    let mut data = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(max + 1).read_to_end(&mut data))
        .map_err(|_| "監査の結果のファイルを読めない")?;
    if data.len() as u64 > max {
        return Err("監査の結果のファイルが大きすぎる");
    }
    Ok(data)
}

fn read_report(path: &Path) -> Result<report::Report, &'static str> {
    let text = String::from_utf8(read_file(path, MAX_REPORT)?)
        .map_err(|_| "監査の結果のファイルの中身が読めない")?;
    Ok(report::parse(&text))
}

fn read(dir: &Path) -> Result<Summary, &'static str> {
    let data = read_file(&dir.join("summary.json"), MAX_FILE)?;
    let broken = "監査の結果のファイルの中身が読めない";
    let version: Version = serde_json::from_slice(&data).map_err(|_| broken)?;
    if version.schema != SCHEMA {
        return Err("監査の結果のファイルの形が、この版の hell-mon で読めるものと違う");
    }
    serde_json::from_slice(&data).map_err(|_| broken)
}

fn clean_host(mut host: AuditHost) -> AuditHost {
    host.last_report = host.last_report.as_deref().and_then(utc);
    host.cve_checked_at = host.cve_checked_at.as_deref().and_then(utc);
    host.os = host.os.as_deref().map(hide);
    host.findings = host.findings.into_iter().map(clean).collect();
    host.resolved = host.resolved.into_iter().map(clean).collect();
    host.findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    host.resolved.sort_by_key(|f| std::cmp::Reverse(f.severity));
    host
}

fn clean(mut f: Finding) -> Finding {
    f.id = hide(&f.id);
    f.subject = hide(&f.subject);
    f.message = hide(&f.message);
    if let Some(ack) = &mut f.acknowledged {
        ack.reason = hide(&ack.reason);
    }
    f
}

/// 秘密らしい所を隠す。版やハッシュは比べて使うので残す
fn hide(text: &str) -> String {
    redact_known(text).into_owned()
}

/// 時刻を UTC の秒までにそろえる。読めなければ `None`
fn utc(text: &str) -> Option<String> {
    let at = OffsetDateTime::parse(text, &Rfc3339).ok()?;
    let at = at.to_offset(UtcOffset::UTC).replace_nanosecond(0).ok()?;
    at.format(&Rfc3339).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_dates_become_folder_names() {
        assert!(is_date("2026-12-02") && is_date("2028-02-29"));
        for bad in [
            "",
            "..",
            "2026-12-2",
            "2026-02-30",
            "2026/12/02",
            "+2026-12-0",
            "2026-12-02/",
            "２０２６",
        ] {
            assert!(!is_date(bad), "{bad}");
        }
    }

    #[test]
    fn times_are_utc_seconds() {
        assert_eq!(
            utc("2026-12-02T07:30:00.123456789+09:00").as_deref(),
            Some("2026-12-01T22:30:00Z")
        );
        assert_eq!(utc("昨日"), None);
    }

    #[test]
    fn a_huge_file_is_not_read() {
        let dir = tempfile::tempdir().unwrap();
        let day = dir.path().join("2026-12-02");
        fs::create_dir(&day).unwrap();
        let file = fs::File::create(day.join("summary.json")).unwrap();
        file.set_len(MAX_FILE + 1).unwrap();
        let reports = AuditReports {
            out: dir.path().to_owned(),
            readers: Vec::new(),
        };
        let found = reports.read(None).unwrap();
        assert!(found.message.unwrap().contains("大きすぎる"));
        fs::write(day.join("summary.json"), "{}").unwrap();
        let file = fs::File::create(day.join(REPORT)).unwrap();
        file.set_len(MAX_REPORT + 1).unwrap();
        let found = reports.report(None).unwrap();
        assert!(found.message.unwrap().contains("大きすぎる"));
    }
}
