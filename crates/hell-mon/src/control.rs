//! 画面からの手動の遮断と解除。押したときだけ、監査されるサーバーに SSH で命じる。
//!
//! サーバーの側は hell-audit の `hell_defense_manual` で、この鍵には強制コマンドが付いている。鍵で
//! できるのは、期限つきの遮断 (`block`)、その解除 (`unblock`)、自動遮断から期限つきで外すこと
//! (`release`) の 3 つだけ。要求は標準入力の JSON 1 行、答えも JSON 1 行。遮断してはいけない相手
//! (許可の一覧、特別な範囲、件数と期限の上限) は、サーバーの側でも必ず確かめる。
//!
//! 命じたことは、送る前に `block_orders` に書き、答えを受けて書き直す。消さないので、誰が、いつ、
//! なぜ遮断し、解除したかが残る。答えが無かったものは「効いたか分からない」として残し、効いたとも、
//! 効いていないとも言わない。

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use sqlx::SqlitePool;
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;
use tokio::sync::{Mutex, Semaphore};
use utoipa::ToSchema;

use crate::blocks::Mechanism;
use crate::config::{ControlHost, ManualBlock};
use crate::query::rfc3339_millis;
use crate::reputation::is_public;

/// 遮断の長さ (時間)。サーバーの側の上限の既定と同じ
pub const BLOCK_HOURS: std::ops::RangeInclusive<u32> = 1..=168;
/// 自動遮断から外しておく長さ (時間)
pub const RELEASE_HOURS: std::ops::RangeInclusive<u32> = 1..=24;
/// 画面の既定の長さ (時間)
pub const DEFAULT_HOURS: u32 = 24;
/// メモの長さの上限 (文字数)
pub const MAX_NOTE: usize = 200;

/// 一度に命じられる数 (待っているものを含む)。画面で人が押すものなので、少なくてよい
const MAX_WAITING: usize = 8;
/// つなぐところから答えまでの、全体の長さ
const TIMEOUT: Duration = Duration::from_secs(20);
/// サーバーの答えと、ssh が書く誤りを読む長さの上限
const MAX_REPLY: u64 = 4096;
const SSH: &str = "/usr/bin/ssh";

/// 命じること
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    /// 手動で遮断する
    Block,
    /// 手動の遮断を外す
    Unblock,
    /// 自動遮断 (webscan と portscan) から外し、しばらく遮断させない
    Release,
}

impl Action {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Action::Block => "block",
            Action::Unblock => "unblock",
            Action::Release => "release",
        }
    }
}

/// 命じた結果
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OrderState {
    /// サーバーで効いた
    Done,
    /// 解除しようとした相手は、サーバーではもう遮断されていなかった
    NotFound,
    /// サーバーが断ったか、送れなかった。効いていない
    Failed,
    /// 答えが無いか、読めない。効いたか分からない
    Unknown,
}

impl OrderState {
    fn name(self) -> &'static str {
        match self {
            OrderState::Done => "done",
            OrderState::NotFound => "not_found",
            OrderState::Failed => "failed",
            OrderState::Unknown => "unknown",
        }
    }
}

/// サーバーに命じることの 1 つ。相手と長さは確かめ済み
#[derive(Debug, Clone)]
pub struct Order {
    action: Action,
    host: String,
    target: IpNet,
    hours: Option<u32>,
    note: String,
    by: String,
}

/// 命じた結果。文は決まった言葉だけで作り、サーバーの答えの文字列は入れない
#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct OrderResult {
    pub action: Action,
    pub host: String,
    pub target: String,
    pub state: OrderState,
    /// 画面に出す説明
    pub message: String,
    /// 外したあとも、この相手をまだ止めている仕組み
    pub covered: Vec<Mechanism>,
    /// 遮断か、自動遮断から外しておく期限。効いたときだけ
    pub expires_at: Option<String>,
}

/// 命じられない理由
#[derive(Debug)]
pub enum OrderError {
    /// 指定の誤り
    Invalid(String),
    /// ほかの命令が終わるのを待っているものが多すぎる
    Busy,
    Other(anyhow::Error),
}

impl From<anyhow::Error> for OrderError {
    fn from(e: anyhow::Error) -> Self {
        OrderError::Other(e)
    }
}

/// 遮断や解除の相手を読む。1 つのアドレスか、/24 (IPv6 は /64) だけを受ける
pub fn parse_target(text: &str) -> Result<IpNet, OrderError> {
    let invalid = |text: &str| Err(OrderError::Invalid(text.to_owned()));
    let text = text.trim();
    let net = match text.parse::<IpAddr>() {
        Ok(ip) => IpNet::from(ip),
        Err(_) => match text.parse::<IpNet>() {
            Ok(net) => net,
            Err(_) => {
                return invalid(
                    "相手は 1 つのアドレスか、203.0.113.0/24 (IPv6 は /64) のような範囲で書く",
                )
            }
        },
    };
    let widths = if net.addr().is_ipv4() {
        [32, 24]
    } else {
        [128, 64]
    };
    if !widths.contains(&net.prefix_len()) {
        return invalid("範囲は /24 (IPv6 は /64) だけ。もっと広い範囲は、ここからは遮断できない");
    }
    if net != net.trunc() {
        return invalid("範囲は先頭のアドレスで書く (203.0.113.0/24)");
    }
    if matches!(net.addr(), IpAddr::V6(ip) if ip.to_ipv4_mapped().is_some())
        || !is_public(net.addr())
    {
        return invalid(
            "内側のネットワーク、Tailscale、予約済みなどの特別なアドレスは、遮断も解除もできない",
        );
    }
    Ok(net)
}

/// 1 つのアドレスは /32 や /128 を付けずに書く
pub fn show(net: &IpNet) -> String {
    if net.prefix_len() == net.max_prefix_len() {
        net.addr().to_string()
    } else {
        net.to_string()
    }
}

/// メモ。改行と、文字の並びを変えて見せる文字は除く
fn clean_note(note: &str) -> Result<String, OrderError> {
    let hidden = |c: &char| {
        c.is_control()
            || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    };
    let note: String = note.chars().filter(|c| !hidden(c)).collect();
    let note = note.trim().to_owned();
    if note.chars().count() > MAX_NOTE {
        return Err(OrderError::Invalid(format!("メモは {MAX_NOTE} 文字まで")));
    }
    Ok(note)
}

impl Order {
    pub fn block(
        host: &str,
        target: &str,
        hours: u32,
        note: &str,
        by: &str,
    ) -> Result<Self, OrderError> {
        if !BLOCK_HOURS.contains(&hours) {
            return Err(OrderError::Invalid(
                "遮断の長さは 1 から 168 時間 (7 日)".into(),
            ));
        }
        let note = clean_note(note)?;
        if note.is_empty() {
            return Err(OrderError::Invalid("なぜ遮断するかを書く".into()));
        }
        Ok(Self::new(
            Action::Block,
            host,
            parse_target(target)?,
            Some(hours),
            note,
            by,
        ))
    }

    pub fn unblock(host: &str, target: &str, note: &str, by: &str) -> Result<Self, OrderError> {
        let note = clean_note(note)?;
        Ok(Self::new(
            Action::Unblock,
            host,
            parse_target(target)?,
            None,
            note,
            by,
        ))
    }

    pub fn release(
        host: &str,
        target: &str,
        hours: u32,
        note: &str,
        by: &str,
    ) -> Result<Self, OrderError> {
        if !RELEASE_HOURS.contains(&hours) {
            return Err(OrderError::Invalid(
                "自動遮断から外しておく長さは 1 から 24 時間".into(),
            ));
        }
        let net = parse_target(target)?;
        if net.prefix_len() == 128 {
            return Err(OrderError::Invalid(
                "IPv6 の自動遮断は /64 ごとなので、/64 で書く".into(),
            ));
        }
        Ok(Self::new(
            Action::Release,
            host,
            net,
            Some(hours),
            clean_note(note)?,
            by,
        ))
    }

    fn new(
        action: Action,
        host: &str,
        target: IpNet,
        hours: Option<u32>,
        note: String,
        by: &str,
    ) -> Self {
        Order {
            action,
            host: host.to_owned(),
            target,
            hours,
            note,
            by: by.to_owned(),
        }
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn target(&self) -> IpNet {
        self.target
    }

    fn seconds(&self) -> Option<i64> {
        self.hours.map(|h| i64::from(h) * 3600)
    }

    /// サーバーに送る 1 行
    fn line(&self) -> String {
        let mut request =
            serde_json::json!({ "op": self.action.name(), "target": show(&self.target) });
        if let Some(seconds) = self.seconds() {
            request["seconds"] = seconds.into();
        }
        format!("{request}\n")
    }
}

/// サーバーの答え
#[derive(Deserialize)]
struct Reply {
    ok: bool,
    #[serde(default)]
    result: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    covered: Vec<String>,
}

/// 答えを読んだもの。`code` は、うまくいかなかった理由の符号 (決まったものだけ)
struct Answer {
    state: OrderState,
    code: Option<&'static str>,
    covered: Vec<Mechanism>,
}

impl Answer {
    fn not(state: OrderState, code: &'static str) -> Self {
        Answer {
            state,
            code: Some(code),
            covered: Vec::new(),
        }
    }

    fn read(action: Action, text: &[u8]) -> Self {
        let Ok(reply) = serde_json::from_slice::<Reply>(text) else {
            return Answer::not(OrderState::Unknown, "reply");
        };
        if !reply.ok {
            // failed は、サーバーの中で答えが途切れたときにも来るので、効いていないとは言い切れない
            return match reply.code.as_str() {
                "bad" => Answer::not(OrderState::Failed, "bad"),
                "reserved" => Answer::not(OrderState::Failed, "reserved"),
                "self" => Answer::not(OrderState::Failed, "self"),
                "allow" => Answer::not(OrderState::Failed, "allow"),
                "full" => Answer::not(OrderState::Failed, "full"),
                "busy" => Answer::not(OrderState::Failed, "busy"),
                "failed" => Answer::not(OrderState::Unknown, "failed"),
                _ => Answer::not(OrderState::Unknown, "reply"),
            };
        }
        let state = match (action, reply.result.as_str()) {
            (Action::Block, "blocked")
            | (Action::Unblock, "unblocked")
            | (Action::Release, "released") => OrderState::Done,
            (Action::Unblock | Action::Release, "not_found") => OrderState::NotFound,
            _ => return Answer::not(OrderState::Unknown, "reply"),
        };
        Answer {
            state,
            code: None,
            covered: Mechanism::ALL
                .into_iter()
                .filter(|m| reply.covered.iter().any(|name| name == m.name()))
                .collect(),
        }
    }
}

/// 画面に出す説明
fn message(action: Action, answer: &Answer) -> &'static str {
    match (answer.state, answer.code.unwrap_or_default()) {
        (OrderState::Done, _) => match action {
            Action::Block => "サーバーで遮断した",
            Action::Unblock => "サーバーの遮断を外した",
            Action::Release => "自動遮断から外した",
        },
        (OrderState::NotFound, _) => "サーバーでは、もう遮断されていなかった",
        (_, code) => explain(code),
    }
}

/// うまくいかなかった理由の説明。`block_orders.code` から、あとでも作れる
pub(crate) fn explain(code: &str) -> &'static str {
    match code {
        "bad" => "サーバーが、相手か長さを受け付けなかった。サーバーの側の上限が短いのかもしれない",
        "reserved" => "特別なアドレスなので、サーバーが断った",
        "self" => "この hell-mon のアドレスを含むので、サーバーが断った。遮断すると、解除も命じられなくなる",
        "allow" => "サーバーの「遮断しない相手」の一覧にあるので、サーバーが断った",
        "full" => "サーバーで同時に扱える数の上限に達している。要らなくなったものを外してから、もう一度行う",
        "busy" => "短い時間に命じすぎたので、サーバーが断った。1 分ほど待って、もう一度行う",
        "failed" => "サーバーの中でうまくいかなかった。効いたか分からない。サーバーの hell-defense-manual のログを確かめる",
        "start" => "ssh を動かせなかった。hell-mon のログを確かめる",
        "unreachable" => {
            "サーバーにつながらなかった。たぶん効いていないが、確かめられない。理由は hell-mon のログにある"
        }
        "timeout" => "時間内に答えが無かった。効いたか分からない。もう一度行ってよい",
        "interrupted" => "命じている途中で hell-mon が止まった。効いたか分からない。もう一度行ってよい",
        _ => "サーバーの答えを読めなかった。効いたか分からない。もう一度行ってよい",
    }
}

/// 命じられるサーバーと、命じ方
#[derive(Debug)]
pub struct Control {
    pool: SqlitePool,
    settings: ManualBlock,
    /// サーバーごとに 1 つずつ命じる。順番が入れ替わると、最後に押したものと違う状態になる
    turns: BTreeMap<String, Mutex<()>>,
    waiting: Semaphore,
    ssh: PathBuf,
    timeout: Duration,
}

impl Control {
    pub fn new(pool: SqlitePool, settings: ManualBlock) -> Self {
        let turns = settings.hosts.keys().map(|h| (h.clone(), Mutex::default()));
        Control {
            turns: turns.collect(),
            pool,
            settings,
            waiting: Semaphore::new(MAX_WAITING),
            ssh: SSH.into(),
            timeout: TIMEOUT,
        }
    }

    /// ssh の場所を変える (試験で使う)
    pub fn with_ssh(mut self, ssh: PathBuf) -> Self {
        self.ssh = ssh;
        self
    }

    /// 答えを待つ長さを変える (試験で使う)
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// 命じられるサーバー (ログのホスト名)
    pub fn hosts(&self) -> impl Iterator<Item = &str> {
        self.settings.hosts.keys().map(String::as_str)
    }

    /// 前の `serve` が答えを受ける前に止まったものを、効いたか分からないとして残す
    pub async fn recover(&self) -> Result<()> {
        sqlx::query("UPDATE block_orders SET state = 'unknown', code = 'interrupted' WHERE state = 'sending'")
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// サーバーに命じ、結果を残して返す。呼び出し側が途中でいなくなっても、最後まで行う
    pub async fn send(self: &Arc<Self>, order: Order) -> Result<OrderResult, OrderError> {
        if !self.settings.hosts.contains_key(&order.host) {
            return Err(OrderError::Invalid(
                "そのサーバーには命じられない。設定の [manual_block.hosts] に無い".into(),
            ));
        }
        let this = self.clone();
        let task = tokio::spawn(async move { this.carry_out(order).await });
        task.await.context("命じる処理が止まった")?
    }

    async fn carry_out(&self, order: Order) -> Result<OrderResult, OrderError> {
        let _slot = self.waiting.try_acquire().map_err(|_| OrderError::Busy)?;
        let (Some(host), Some(turn)) = (
            self.settings.hosts.get(&order.host),
            self.turns.get(&order.host),
        ) else {
            return Err(anyhow::anyhow!("設定に無いサーバー").into());
        };
        let _turn = turn.lock().await;
        // 送る前に残す。残せなければ送らない
        let id = sqlx::query(
            "INSERT INTO block_orders (action, host, target, seconds, note, ordered_by, ordered_at, state) \
             VALUES (?, ?, ?, ?, ?, ?, ?, 'sending')",
        )
        .bind(order.action.name())
        .bind(&order.host)
        .bind(order.target.to_string())
        .bind(order.seconds())
        .bind(&order.note)
        .bind(&order.by)
        .bind(now())
        .execute(&self.pool)
        .await
        .context("遮断の記録を書けない")?
        .last_insert_rowid();
        let answer = self.ask(host, &order).await;
        let done = now();
        tracing::info!(
            "画面からの{}: {} {} ({}) 結果 {} {}",
            match order.action {
                Action::Block => "遮断",
                Action::Unblock => "解除",
                Action::Release => "自動遮断の解除",
            },
            order.host,
            show(&order.target),
            order.by,
            answer.state.name(),
            answer.code.unwrap_or_default()
        );
        sqlx::query("UPDATE block_orders SET state = ?, code = ?, done_at = ? WHERE id = ?")
            .bind(answer.state.name())
            .bind(answer.code)
            .bind(done)
            .bind(id)
            .execute(&self.pool)
            .await
            .context("遮断の結果を書けない")?;
        let took = answer.state == OrderState::Done;
        Ok(OrderResult {
            action: order.action,
            message: message(order.action, &answer).to_owned(),
            state: answer.state,
            covered: answer.covered,
            expires_at: order
                .seconds()
                .filter(|_| took)
                .map(|s| rfc3339_millis(done + s * 1000)),
            target: show(&order.target),
            host: order.host,
        })
    }

    async fn ask(&self, host: &ControlHost, order: &Order) -> Answer {
        let mut command = self.command(host);
        let mut child = match command.spawn() {
            Ok(child) => child,
            Err(e) => {
                tracing::error!("{} を動かせない: {e}", self.ssh.display());
                return Answer::not(OrderState::Failed, "start");
            }
        };
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let line = order.line();
        let talk = async {
            let write = async {
                if let Some(mut stdin) = stdin {
                    // 先に切られたときの誤りは、終わり方と答えで分かる
                    let _ = stdin.write_all(line.as_bytes()).await;
                }
            };
            let ((), out, err) = tokio::join!(write, read(stdout), read(stderr));
            (out, err, child.wait().await)
        };
        // 時間が過ぎたら、child を手放すときに ssh を止める (kill_on_drop)
        let Ok((out, err, status)) = tokio::time::timeout(self.timeout, talk).await else {
            tracing::warn!("{} の答えが {:?} 待っても無い", order.host, self.timeout);
            return Answer::not(OrderState::Unknown, "timeout");
        };
        if !err.is_empty() {
            // 相手が書いたものを含むので、制御文字を無害にして残す
            tracing::warn!(
                "{} への ssh: {:?}",
                order.host,
                String::from_utf8_lossy(&err)
            );
        }
        // ssh そのものの失敗は 255 で終わる
        if out.is_empty() && status.is_ok_and(|s| s.code() == Some(255)) {
            return Answer::not(OrderState::Unknown, "unreachable");
        }
        Answer::read(order.action, &out)
    }

    /// シェルを通さずに ssh を動かす。人の ssh の設定、エージェント、環境変数は使わない
    fn command(&self, host: &ControlHost) -> Command {
        let mut command = Command::new(&self.ssh);
        command
            .env_clear()
            .args(["-F", "none", "-T", "-x", "-a"])
            .arg("-i")
            .arg(&self.settings.key)
            .args(["-l", &host.user, "-p", &host.port.to_string()]);
        for option in [
            "BatchMode=yes",
            "IdentitiesOnly=yes",
            "IdentityAgent=none",
            "PreferredAuthentications=publickey",
            "StrictHostKeyChecking=yes",
            "GlobalKnownHostsFile=/dev/null",
            "UpdateHostKeys=no",
            "ForwardAgent=no",
            "ClearAllForwardings=yes",
            "PermitLocalCommand=no",
            "ControlPath=none",
            "ConnectTimeout=10",
            "LogLevel=ERROR",
        ] {
            command.args(["-o", option]);
        }
        command
            .arg("-o")
            .arg(format!(
                "UserKnownHostsFile={}",
                quoted(&self.settings.known_hosts)
            ))
            .arg("--")
            .arg(&host.address)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        command
    }
}

/// ssh の `-o` の値は空白で分かれるので、引用符で囲む (引用符などを含む場所は設定で断ってある)
fn quoted(path: &Path) -> String {
    format!("\"{}\"", path.display())
}

/// 上限まで読み、残りは捨てる。捨てずに閉じると、書いている途中の ssh が失敗で終わる
async fn read(from: Option<impl tokio::io::AsyncRead + Unpin>) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(mut from) = from {
        let _ = (&mut from).take(MAX_REPLY).read_to_end(&mut out).await;
        let _ = tokio::io::copy(&mut from, &mut tokio::io::sink()).await;
    }
    out
}

fn now() -> i64 {
    (OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000) as i64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_target_is_one_address_or_one_small_range() {
        for (text, shown) in [
            (" 11.22.33.44 ", "11.22.33.44"),
            ("11.22.33.44/32", "11.22.33.44"),
            ("11.22.33.0/24", "11.22.33.0/24"),
            ("2A00:1::1", "2a00:1::1"),
            ("2a00:1:2:3::/64", "2a00:1:2:3::/64"),
        ] {
            assert_eq!(show(&parse_target(text).unwrap()), shown);
        }
    }

    #[test]
    fn a_note_cannot_hide_or_reorder_text() {
        assert_eq!(clean_note(" a\n\u{202e}b\u{1b}[31m ").unwrap(), "ab[31m");
        assert!(clean_note(&"x".repeat(201)).is_err());
    }

    #[test]
    fn only_known_answers_count_as_done() {
        let state = |action, text: &str| Answer::read(action, text.as_bytes()).state;
        let ok = r#"{"ok": true, "result": "blocked", "covered": ["manual", "x"]}"#;
        assert_eq!(state(Action::Block, ok), OrderState::Done);
        assert_eq!(
            Answer::read(Action::Block, ok.as_bytes()).covered,
            [Mechanism::Manual]
        );
        assert_eq!(state(Action::Release, ok), OrderState::Unknown);
        let gone = r#"{"ok": true, "result": "not_found", "covered": []}"#;
        assert_eq!(state(Action::Unblock, gone), OrderState::NotFound);
        assert_eq!(state(Action::Block, gone), OrderState::Unknown);
        assert_eq!(
            state(Action::Block, r#"{"ok": false, "code": "allow"}"#),
            OrderState::Failed
        );
        assert_eq!(
            state(Action::Block, r#"{"ok": false, "code": "failed"}"#),
            OrderState::Unknown
        );
    }
}
