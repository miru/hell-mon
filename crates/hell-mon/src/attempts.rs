//! パスワードの総当たりを、送信元ごとの回数で止める。
//!
//! ユーザーではなく送信元を止める。ユーザーを止めると、間違え続けるだけでほかの人を締め出せる。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// [`WINDOW`] のあいだに間違えてよい回数
const MAX_FAILURES: u32 = 10;
const WINDOW: Duration = Duration::from_secs(5 * 60);

#[derive(Debug)]
struct Tries {
    since: Instant,
    count: u32,
    /// 断ったことをログに書いた (断るたびに書くと、ログを埋められる)
    logged: bool,
}

/// 送信元ごとの、間違えた回数
#[derive(Debug, Default)]
pub struct Attempts(Mutex<HashMap<IpAddr, Tries>>);

impl Attempts {
    /// パスワードを確かめる前に数える (並べて送っても、試せる数は変わらない)。
    /// 多すぎれば、次に試せるまでの長さを返す
    pub fn start(&self, from: IpAddr) -> Result<(), Duration> {
        self.start_at(from, Instant::now())
    }

    fn start_at(&self, from: IpAddr, now: Instant) -> Result<(), Duration> {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        all.retain(|_, t| now.duration_since(t.since) < WINDOW);
        let tries = all.entry(sender(from)).or_insert(Tries {
            since: now,
            count: 0,
            logged: false,
        });
        if tries.count >= MAX_FAILURES {
            if !tries.logged {
                tries.logged = true;
                tracing::warn!("{from} がパスワードを間違え続けているので、しばらく断る");
            }
            return Err(WINDOW.saturating_sub(now.duration_since(tries.since)));
        }
        tries.count += 1;
        Ok(())
    }

    /// 間違いではなかったので、[`Attempts::start`] で数えた分を戻す
    pub fn forgive(&self, from: IpAddr) {
        let mut all = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(tries) = all.get_mut(&sender(from)) {
            tries.count = tries.count.saturating_sub(1);
        }
    }
}

/// 1 台と数えるアドレス。IPv6 では 1 台がアドレスをいくつでも使えるので、/64 を 1 つと数える
pub(crate) fn sender(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() >> 64 << 64)),
        ip => ip,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failures_are_forgotten_after_the_window() {
        let attempts = Attempts::default();
        let ip = "192.0.2.1".parse().unwrap();
        let start = Instant::now();
        for _ in 0..MAX_FAILURES {
            attempts.start_at(ip, start).unwrap();
        }
        let later = start + Duration::from_secs(60);
        assert_eq!(
            attempts.start_at(ip, later),
            Err(WINDOW - Duration::from_secs(60))
        );
        // 断られた分で、待つ長さは延びない
        assert!(attempts.start_at(ip, start + WINDOW).is_ok());
        assert_eq!(attempts.0.lock().unwrap().len(), 1);
    }
}
