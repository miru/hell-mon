//! ログが届かなくなっていないかを見る。
//!
//! ログを送る側、受け口、`hell-mon ingest` のどれが止まっても、画面は前の数字のまま動かなくなり、
//! 攻撃が無いのと見分けにくい。ホストごとに、いちばん新しいイベントの時刻が古ければ、画面と MCP で知らせる。
//! どこで止まったかまでは分からない。

use std::ops::RangeInclusive;

use serde::Serialize;
use time::format_description::well_known::Rfc3339;
use time::{Duration, OffsetDateTime};
use utoipa::ToSchema;

use crate::query::HostInfo;

/// `[arrival] max_silent_minutes` に書ける値。0 は見張らない
pub const MINUTES_RANGE: RangeInclusive<u32> = 0..=43_200;

/// 届いていないとみなすまでの時間と、見なくてよいホスト
#[derive(Debug, Clone)]
pub struct ArrivalWatch {
    pub max_silent_minutes: u32,
    pub ignore_hosts: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ArrivalState {
    /// どのホストからも、決めた時間の内に届いている
    Ok,
    /// 決めた時間を過ぎても届いていないホストがある
    Silent,
    /// ログがまだ 1 件も届いていない
    Missing,
}

/// 届いていないホスト
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct SilentHost {
    /// ホスト名。ログにホストが無いものは null
    pub host: Option<String>,
    /// いちばん新しいイベントの時刻 (UTC、RFC 3339)
    pub last_seen: Option<String>,
}

/// ログが届いているか
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct ArrivalStatus {
    pub state: ArrivalState,
    pub max_silent_minutes: u32,
    /// 届いていないホスト。件数の多い順
    pub silent: Vec<SilentHost>,
    /// 知らせる文。`ok` なら null
    pub message: Option<String>,
}

impl ArrivalWatch {
    /// `hosts` はログを送ってきたホストの一覧 (`Queries::hosts`)
    pub fn status(&self, hosts: &[HostInfo], now: OffsetDateTime) -> ArrivalStatus {
        let limit = Duration::minutes(self.max_silent_minutes.into());
        let mut silent = Vec::new();
        let mut told = Vec::new();
        for info in hosts {
            if info
                .host
                .as_ref()
                .is_some_and(|h| self.ignore_hosts.contains(h))
            {
                continue;
            }
            let last = info
                .last_seen
                .as_deref()
                .and_then(|at| OffsetDateTime::parse(at, &Rfc3339).ok());
            // 時刻が分からないものは、届いているとは言えない
            if last.is_some_and(|at| now - at <= limit) {
                continue;
            }
            told.push(format!(
                "{} ({})",
                info.host.as_deref().unwrap_or("ホスト不明"),
                last.map_or_else(|| "時刻不明".to_owned(), |at| ago(now - at)),
            ));
            silent.push(SilentHost {
                host: info.host.clone(),
                last_seen: info.last_seen.clone(),
            });
        }
        let (state, message) = if hosts.is_empty() {
            (
                ArrivalState::Missing,
                Some("ログがまだ 1 件も届いていない".to_owned()),
            )
        } else if silent.is_empty() {
            (ArrivalState::Ok, None)
        } else {
            let rest = told.len().saturating_sub(MAX_NAMES);
            told.truncate(MAX_NAMES);
            let mut names = told.join("、");
            if rest > 0 {
                names.push_str(&format!("、ほか {rest} 台"));
            }
            (
                ArrivalState::Silent,
                Some(format!(
                    "ログが届いていない。最後に届いたのは {names}。上限 {} 分。\
                     送る側、受け口、hell-mon ingest のどれかが止まっているかもしれない",
                    self.max_silent_minutes
                )),
            )
        };
        ArrivalStatus {
            state,
            max_silent_minutes: self.max_silent_minutes,
            silent,
            message,
        }
    }
}

/// 知らせる文に名前を出すホストの数。残りは数だけにする
const MAX_NAMES: usize = 5;

/// どれだけ前か。大きな単位に丸める (切り捨て)
fn ago(age: Duration) -> String {
    match age.whole_minutes() {
        m if m < 120 => format!("{m} 分前"),
        m if m < 48 * 60 => format!("{} 時間前", m / 60),
        m => format!("{} 日前", m / (24 * 60)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-22 14:30 UTC);

    fn host(name: Option<&str>, last_seen: Option<&str>) -> HostInfo {
        HostInfo {
            host: name.map(str::to_owned),
            events: 1,
            first_seen: last_seen.map(str::to_owned),
            last_seen: last_seen.map(str::to_owned),
        }
    }

    fn watch() -> ArrivalWatch {
        ArrivalWatch {
            max_silent_minutes: 30,
            ignore_hosts: vec!["retired".into()],
        }
    }

    #[test]
    fn quiet_until_the_limit_has_passed() {
        let at_limit = [host(Some("web1"), Some("2026-12-22T14:00:00Z"))];
        let ok = watch().status(&at_limit, NOW);
        assert_eq!((ok.state, ok.message), (ArrivalState::Ok, None));
        assert!(ok.silent.is_empty());

        let over = watch().status(&at_limit, NOW + Duration::minutes(1));
        assert_eq!(over.state, ArrivalState::Silent);
        assert_eq!(over.silent[0].host.as_deref(), Some("web1"));
        let message = over.message.unwrap();
        assert!(message.contains("web1 (31 分前)"), "{message}");
        assert!(message.contains("上限 30 分"), "{message}");
    }

    #[test]
    fn tells_only_the_silent_hosts() {
        let hosts = [
            host(Some("web1"), Some("2026-12-22T14:29:00Z")),
            host(Some("web2"), Some("2026-12-22T03:29:32.446Z")),
            host(None, Some("2026-12-19T14:30:00Z")),
            host(Some("retired"), Some("2026-01-01T00:00:00Z")),
        ];
        let status = watch().status(&hosts, NOW);
        let names: Vec<_> = status.silent.iter().map(|h| h.host.as_deref()).collect();
        assert_eq!(names, [Some("web2"), None]);
        let message = status.message.unwrap();
        assert!(message.contains("web2 (11 時間前)"), "{message}");
        assert!(message.contains("ホスト不明 (3 日前)"), "{message}");
        assert!(!message.contains("web1") && !message.contains("retired"));
    }

    #[test]
    fn names_only_a_few_hosts_in_the_message() {
        let hosts: Vec<_> = (1..=7)
            .map(|n| host(Some(&format!("web{n}")), Some("2026-12-22T12:00:00Z")))
            .collect();
        let status = watch().status(&hosts, NOW);
        assert_eq!(status.silent.len(), 7);
        let message = status.message.unwrap();
        assert!(message.contains("web5") && !message.contains("web6"));
        assert!(message.contains("ほか 2 台"), "{message}");
    }

    #[test]
    fn nothing_arrived_yet_is_told_too() {
        for hosts in [vec![], vec![host(Some("retired"), None)]] {
            let status = watch().status(&hosts, NOW);
            // 見なくてよいホストしか無いときは、知らせることも無い
            let expected = if hosts.is_empty() {
                ArrivalState::Missing
            } else {
                ArrivalState::Ok
            };
            assert_eq!(status.state, expected);
            assert_eq!(status.message.is_some(), hosts.is_empty());
        }
        // 時刻の分からないホストを「届いている」とは見せない
        let unknown = watch().status(&[host(Some("web1"), None)], NOW);
        assert_eq!(unknown.state, ArrivalState::Silent);
        assert!(unknown.message.unwrap().contains("web1 (時刻不明)"));
    }

    #[test]
    fn a_clock_ahead_is_not_silence() {
        let ahead = [host(Some("web1"), Some("2026-12-22T14:39:00Z"))];
        assert_eq!(watch().status(&ahead, NOW).state, ArrivalState::Ok);
    }
}
