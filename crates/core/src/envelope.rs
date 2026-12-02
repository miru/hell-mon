//! 全ソース共通の 1 行の外枠。
//!
//! Mac の rsyslog (helium-audit の `mac/logs/rsyslog.conf` の `HeliumLine`) は次の形で書く:
//!
//! ```text
//! <helium の時刻 RFC 3339> <facility>.<severity> <tag><本文>
//! 2026-12-02T03:14:15+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 ...
//! 2026-12-02T09:00:00+09:00 auth.info sshd-session[1234]: Accepted publickey for ...
//! ```

use thiserror::Error;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// 1 行を外枠で分けた結果。文字列は元の行を借用する。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// 行の時刻 (helium の時刻。オフセットは行に書かれたまま)
    pub ts: OffsetDateTime,
    pub facility: &'a str,
    pub severity: &'a str,
    /// タグのプログラム名 (`sshd-session[1234]:` なら `sshd-session`)
    pub program: &'a str,
    pub pid: Option<u32>,
    /// タグの後ろの本文 (先頭の空白は除く)
    pub msg: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvelopeError {
    #[error("時刻がない")]
    MissingTimestamp,
    #[error("時刻が RFC 3339 でない")]
    BadTimestamp,
    #[error("facility.severity がない")]
    MissingPriority,
    #[error("タグがない")]
    MissingTag,
}

impl<'a> Envelope<'a> {
    pub fn parse(line: &'a str) -> Result<Self, EnvelopeError> {
        let line = line.trim_end_matches(['\n', '\r']);
        let (ts, rest) = line
            .split_once(' ')
            .ok_or(EnvelopeError::MissingTimestamp)?;
        let ts = OffsetDateTime::parse(ts, &Rfc3339).map_err(|_| EnvelopeError::BadTimestamp)?;

        let (priority, rest) = rest.split_once(' ').ok_or(EnvelopeError::MissingPriority)?;
        let (facility, severity) = priority
            .split_once('.')
            .filter(|(f, s)| is_word(f) && is_word(s))
            .ok_or(EnvelopeError::MissingPriority)?;

        // タグは「プログラム名」「プログラム名[pid]」のあとに ':' が付く。本文との間の空白は rsyslog が補う
        let tag_end = rest.find([':', ' ']).unwrap_or(rest.len());
        let (tag, after) = rest.split_at(tag_end);
        let (program, pid) = match tag.split_once('[') {
            Some((program, pid)) => (program, pid.strip_suffix(']').and_then(|p| p.parse().ok())),
            None => (tag, None),
        };
        if program.is_empty() {
            return Err(EnvelopeError::MissingTag);
        }
        let msg = after.strip_prefix(':').unwrap_or(after).trim_start();

        Ok(Envelope {
            ts,
            facility,
            severity,
            program,
            pid,
            msg,
        })
    }
}

fn is_word(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    #[test]
    fn kernel_line() {
        let e = Envelope::parse(
            "2026-12-02T03:14:15+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT=",
        )
        .unwrap();
        assert_eq!(e.ts, datetime!(2026-12-02 03:14:15 +9));
        assert_eq!((e.facility, e.severity), ("kern", "warning"));
        assert_eq!((e.program, e.pid), ("kernel", None));
        assert_eq!(e.msg, "[UFW BLOCK] IN=ens3 OUT=");
    }

    #[test]
    fn tag_with_pid_and_fractional_seconds() {
        let e = Envelope::parse(
            "2026-12-02T09:00:00.123456+09:00 auth.info sshd-session[1234]: Accepted publickey\n",
        )
        .unwrap();
        assert_eq!((e.program, e.pid), ("sshd-session", Some(1234)));
        assert_eq!(e.msg, "Accepted publickey");
    }

    #[test]
    fn sudo_keeps_body_without_leading_spaces() {
        let e = Envelope::parse(
            "2026-12-02T09:01:00+09:00 authpriv.notice sudo:     miru : TTY=pts/0 ; USER=root",
        )
        .unwrap();
        assert_eq!(e.program, "sudo");
        assert_eq!(e.msg, "miru : TTY=pts/0 ; USER=root");
    }

    #[test]
    fn empty_body() {
        let e = Envelope::parse("2026-12-02T09:01:00Z daemon.info systemd[1]:").unwrap();
        assert_eq!((e.program, e.pid, e.msg), ("systemd", Some(1), ""));
    }

    #[test]
    fn rejects_broken_lines() {
        assert_eq!(Envelope::parse(""), Err(EnvelopeError::MissingTimestamp));
        assert_eq!(
            Envelope::parse("yesterday kern.info kernel: x"),
            Err(EnvelopeError::BadTimestamp)
        );
        assert_eq!(
            Envelope::parse("2026-12-02T09:01:00Z kernel: x"),
            Err(EnvelopeError::MissingPriority)
        );
        assert_eq!(
            Envelope::parse("2026-12-02T09:01:00Z kern.info : x"),
            Err(EnvelopeError::MissingTag)
        );
    }
}
