//! 遮断した相手が、その前に正常に使えていたか。誤検知かもしれない遮断を見つけるための目安。
//!
//! 探りに来た相手は、来てすぐに遮断されるか、断られる要求のほうが多い。前から続けて使えていた相手や、
//! SSH でログインできた相手の遮断は、正規の利用者を止めたのかもしれない。攻撃者も正常な要求は送れるので、
//! これだけで誤検知と決めることはできない。

use std::net::IpAddr;

use anyhow::Result;
use ipnet::IpNet;
use serde::Serialize;
use sqlx::{QueryBuilder, Sqlite};
use utoipa::ToSchema;

use crate::query::{rfc3339_millis, Queries};

const HOUR: i64 = 60 * 60 * 1000;
/// 遮断の前の、どこまでを見るか
const LOOKBACK_DAYS: i64 = 7;
/// 使えていたとみなす、成功した要求の数。トップページを 1 度読むだけの探りを外す
const MIN_SUCCESS: i64 = 10;
/// 最初の成功から遮断までの、いちばん短い時間。来たばかりの相手を外す
const MIN_AGE: i64 = HOUR;
/// 1 つの遮断で読むイベントの数の上限 (新しい順)。要求の多い相手でも、画面を待たせない
const MAX_EVENTS: i64 = 10_000;

/// 遮断の前に正常に使えていた記録。文は決まった言葉と数だけで作る
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct PriorUse {
    /// `web` (遮断した相手からの要求が成功していた)、`web_net` (WAF が止めた相手と同じ /24 からの
    /// 要求が成功していた)、`login` (SSH のログインに成功していた)
    pub code: String,
    /// 日本語の説明
    pub text: String,
    /// 成功した数。イベントが 1 万件より多いときは、新しい 1 万件の中で数える
    pub count: i64,
    /// 遮断の前の 7 日の中で、最初と最後に成功した時刻
    pub first_seen: String,
    pub last_seen: String,
}

/// 送信元 1 つの、成功と失敗の数、最初と最後の成功の時刻、ログインの成功の数、その最初と最後の時刻、範囲全体のイベントの数
type SourceRow = (
    String,
    i64,
    i64,
    Option<i64>,
    Option<i64>,
    i64,
    Option<i64>,
    Option<i64>,
    // 上限で切る前のイベントの数
    i64,
);

#[derive(Default)]
struct Uses {
    count: i64,
    failed: i64,
    span: Option<(i64, i64)>,
}

impl Uses {
    fn add(&mut self, count: i64, failed: i64, first: Option<i64>, last: Option<i64>) {
        self.count += count;
        self.failed += failed;
        if let (Some(first), Some(last)) = (first, last) {
            let (a, b) = self.span.unwrap_or((first, last));
            self.span = Some((a.min(first), b.max(last)));
        }
    }

    fn mark(&self, code: &str, text: String) -> Option<PriorUse> {
        let (first, last) = self.span?;
        Some(PriorUse {
            code: code.to_owned(),
            text,
            count: self.count,
            first_seen: rfc3339_millis(first),
            last_seen: rfc3339_millis(last),
        })
    }

    /// 続けて使えていたか: 数があり、失敗より多く、来たばかりでない
    fn is_steady(&self, blocked: i64) -> bool {
        self.count >= MIN_SUCCESS
            && self.count > self.failed
            && self
                .span
                .is_some_and(|(first, _)| blocked - first >= MIN_AGE)
    }
}

/// `net` のアドレスがすべて入る、`src_ip` の文字列の範囲。余分なものも入るので、読んでから確かめる
fn text_range(net: &IpNet) -> Option<(String, String)> {
    if net.prefix_len() == net.max_prefix_len() {
        // '!' は、アドレスに使うどの文字よりも前。続きのあるもの (.5 に対する .50) は入らない
        let ip = net.addr().to_string();
        return Some((ip.clone(), format!("{ip}!")));
    }
    // '/' は '.' の次の文字、';' は ':' の次の文字
    let (prefix, dot, next) = match net {
        IpNet::V4(net) => {
            let octets = net.addr().octets();
            let whole = octets.iter().take(usize::from(net.prefix_len() / 8));
            (whole.map(u8::to_string).collect::<Vec<_>>(), '.', '/')
        }
        // 0 の区切りからは `::` に省かれることがあるので、その前までで探す
        IpNet::V6(net) => {
            let segments = net.addr().segments();
            let whole = segments
                .iter()
                .take(usize::from(net.prefix_len() / 16))
                .take_while(|s| **s != 0);
            (whole.map(|s| format!("{s:x}")).collect(), ':', ';')
        }
    };
    if prefix.is_empty() {
        return None;
    }
    let prefix = prefix.join(&dot.to_string());
    Some((format!("{prefix}{dot}"), format!("{prefix}{next}")))
}

impl Queries {
    /// `net` を遮断した時刻 (UNIX 時刻のミリ秒) より前に、そのサーバーを正常に使えていた記録。
    ///
    /// `by_waf` は、WAF が止めた要求で遮断したか。このときは、同じ /24 のほかのアドレスも見る。1 つの
    /// サービスがいくつものアドレスから来ると、止まったアドレスには記録が無いことがある。無いものを探す
    /// 要求やポートの走査では、近くの相手が正常でも、その相手が正常とは言えないので見ない
    pub(crate) async fn prior_use(
        &self,
        host: Option<&str>,
        net: IpNet,
        blocked: i64,
        by_waf: bool,
    ) -> Result<Vec<PriorUse>> {
        // IPv6 は初めから /64 で遮断する
        let around = match net {
            IpNet::V4(v4) if by_waf && v4.prefix_len() > 24 => {
                IpNet::new(net.addr(), 24).map_or(net, |n| n.trunc())
            }
            _ => net,
        };
        let Some((low, high)) = text_range(&around) else {
            return Ok(Vec::new());
        };
        // 索引と順番を決めておく (CROSS JOIN は左から読む)。任せると、ほかの送信元のイベントまで全部
        // 読むことがある
        let mut qb = QueryBuilder::<Sqlite>::new(
            "WITH seen AS (SELECT src_ip, ts, found, \
                 kind = 'sshd' AS login, \
                 CASE WHEN kind = 'sshd' THEN 0 ELSE COALESCE(attrs ->> '$.status', 0) END AS status \
                 FROM (SELECT id, COUNT(*) OVER () AS found FROM events INDEXED BY events_src_ip_ts \
                 WHERE src_ip >= ",
        );
        qb.push_bind(low)
            .push(" AND src_ip < ")
            .push_bind(high)
            .push(" AND ts >= ")
            .push_bind(blocked - LOOKBACK_DAYS * 24 * HOUR)
            .push(" AND ts < ")
            .push_bind(blocked)
            .push(" ORDER BY ts DESC LIMIT ")
            .push_bind(MAX_EVENTS)
            .push(") CROSS JOIN events USING (id) WHERE host IS ")
            .push_bind(host.map(str::to_owned))
            .push(
                " AND (kind IN ('nginx_access', 'apache_access') \
                       OR (kind = 'sshd' AND action = 'login_ok'))) \
                 SELECT src_ip, \
                 COUNT(*) FILTER (WHERE status BETWEEN 200 AND 299) AS ok, \
                 COUNT(*) FILTER (WHERE status >= 400) AS failed, \
                 MIN(ts) FILTER (WHERE status BETWEEN 200 AND 299) AS ok_first, \
                 MAX(ts) FILTER (WHERE status BETWEEN 200 AND 299) AS ok_last, \
                 COUNT(*) FILTER (WHERE login) AS logins, \
                 MIN(ts) FILTER (WHERE login) AS login_first, \
                 MAX(ts) FILTER (WHERE login) AS login_last, MAX(found) \
                 FROM seen GROUP BY src_ip",
            );
        let rows: Vec<SourceRow> = qb.build_query_as().fetch_all(&self.pool).await?;

        let mut more = false;
        let (mut own, mut near, mut login) = (Uses::default(), Uses::default(), Uses::default());
        for (src, ok, failed, first, last, logins, login_first, login_last, found) in rows {
            more |= found > MAX_EVENTS;
            let Ok(ip) = src.parse::<IpAddr>() else {
                continue;
            };
            if around.contains(&ip) {
                near.add(ok, failed, first, last);
            }
            if net.contains(&ip) {
                own.add(ok, failed, first, last);
                login.add(logins, 0, login_first, login_last);
            }
        }
        let more = if more { "以上" } else { "" };
        let web = |from: &str, uses: &Uses| {
            format!(
                "遮断の前の {LOOKBACK_DAYS} 日に、{from}成功した要求が {} 件{more}あった (失敗は {} 件{more})",
                uses.count, uses.failed
            )
        };
        let mut out = Vec::new();
        out.extend(login.mark(
            "login",
            format!(
                "遮断の前の {LOOKBACK_DAYS} 日に、SSH のログインに {} 回{more}成功していた",
                login.count
            ),
        ));
        if own.is_steady(blocked) {
            out.extend(own.mark("web", web("", &own)));
        } else if around != net && near.is_steady(blocked) {
            out.extend(near.mark("web_net", web("同じ /24 から", &near)));
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_text_range_holds_every_way_to_write_an_address() {
        for (net, inside, outside) in [
            ("192.0.2.0/24", "192.0.2.255", "192.0.20.1"),
            ("2001:db8:1:2::/64", "2001:db8:1:2::9", "2001:db8:1:20::9"),
            // 0 の区切りは省かれる
            ("2001:db8::/64", "2001:db8::9", "2001:db9::9"),
            ("2001:db8:0:5::/64", "2001:db8:0:5:1::", "2001:dba::"),
            // 1 つのアドレス
            ("192.0.2.5/32", "192.0.2.5", "192.0.2.50"),
            ("2001:db8::5/128", "2001:db8::5", "2001:db8::51"),
        ] {
            let (low, high) = text_range(&net.parse().unwrap()).unwrap();
            let holds = |ip: &str| *low <= *ip && *ip < *high;
            let ip: IpAddr = inside.parse().unwrap();
            assert!(holds(&ip.to_string()), "{net} {inside}");
            assert!(!holds(outside), "{net} {outside}");
        }
        // 先頭が 0 のアドレスは、インターネットから来ない
        assert_eq!(text_range(&"::/64".parse().unwrap()), None);
    }
}
