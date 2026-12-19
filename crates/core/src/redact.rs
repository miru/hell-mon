//! 秘密らしい文字列のマスク。
//!
//! ログには、コマンドの引数や URL に書かれたパスワード、トークン、API キーが紛れ込む
//! (例: sudo.log の `pro attach <トークン>`)。本体は行を読んだ直後、パーサーに渡す前に
//! [`redact`] を通す。パーサーが作る項目もデータベースに入る生の行も、マスク済みの行から作られる。
//! 元のログファイルには触れない。
//!
//! 迷ったら隠す側に倒す。秘密でないものが `***` になることはある。

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::{Captures, Regex};

/// 秘密の代わりに入れる文字列
pub const MASK: &str = "***";

/// これより短い文字の並びは「でたらめな長い文字列」として扱わない
const MIN_RANDOM_LEN: usize = 24;
/// 16 進数だけの並びはこの長さから隠す (短いものはコミット id などに多い)
const MIN_HEX_LEN: usize = 32;
/// 1 文字あたりの情報量 (ビット) がこれ以上なら、でたらめな並びとみなす
const MIN_ENTROPY: f64 = 3.3;

/// 名前に含まれていたら、その値を秘密とみなす語
const SECRET_WORDS: &str = "passw(?:or)?d|passphrase|secret|token|api[_-]?key|access[_-]?key|\
                            private[_-]?key|auth[_-]?key|credentials?|signature";

/// `(前置き)(値)` の形の規則。前置きを残し、値を [`MASK`] にする。
/// 値が `-` で始まるときは次のオプションなので隠さない。
static PREFIXED: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    let value = r#"(?P<v>"[^"]*"|'[^']*'|[^\s&;,"']+)"#;
    [
        // URL に書いたパスワード: scheme://user:パスワード@host
        r"(?P<p>\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s/:@]*:)(?P<v>[^\s/@]+)(?P<s>@)".to_owned(),
        // Authorization: Bearer xxx / Authorization: xxx
        r#"(?i)(?P<p>\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|digest|token|negotiate)\s+)?)(?P<v>[^\s"',;]+)"#.to_owned(),
        // 文中の Bearer xxx
        r"(?i)(?P<p>\bbearer\s+)(?P<v>[a-z0-9._~+/=-]{16,})".to_owned(),
        // Ubuntu Pro のトークン: pro attach <トークン>
        r"(?i)(?P<p>\b(?:pro|ua|ubuntu-advantage)\s+attach\s+(?:--?\S+\s+)*)(?P<v>[^\s-]\S*)".to_owned(),
        // mysql -pパスワード
        r"(?i)(?P<p>\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^|;&]*?\s-p)(?P<v>[^\s-]\S*)".to_owned(),
        // sshpass -p パスワード
        r"(?i)(?P<p>\bsshpass\s+-p\s*)(?P<v>\S+)".to_owned(),
        // docker login -p パスワード
        r"(?i)(?P<p>\b(?:docker|podman|nerdctl)\s+login\b[^|;&]*?\s-p\s*)(?P<v>\S+)".to_owned(),
        // curl -u user:パスワード
        r"(?P<p>\s(?:-u|--user)[=\s]+[^\s:]+:)(?P<v>\S+)".to_owned(),
        // --password xxx / --token=xxx などのオプション
        format!(
            r"(?i)(?P<p>(?:^|\s)--?[a-z0-9-]*(?:{SECRET_WORDS}|pass)[a-z0-9-]*(?:=|\s+)){value}"
        ),
        // password=xxx / "api_key": "xxx" / DB_PASSWORD: xxx
        format!(
            r#"(?i)(?P<p>[a-z0-9_.-]*(?:{SECRET_WORDS})[a-z0-9_.-]*["']?\s*[=:]\s*){value}"#
        ),
    ]
    .iter()
    .map(|re| Regex::new(re).expect("マスクの正規表現"))
    .collect()
});

/// URL のクエリなどの短い名前: ?key=xxx&sig=xxx
static SHORT_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?P<p>(?:^|[?&;\s"'])(?:pass|pw|key|sig|auth|sid|session(?:id)?)=)(?P<v>[^\s&;"']+)"#)
        .expect("マスクの正規表現")
});

/// 丸ごと隠すもの: 秘密鍵のブロックと、形でそれと分かるトークン
static WHOLE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
        // JWT
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?:\.[A-Za-z0-9_-]*)?",
        // GitHub, GitLab, npm, Slack, Stripe, OpenAI/Anthropic 形式, Tailscale, AWS, Google
        r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|xox[abeoprs]-[A-Za-z0-9-]{10,}|[spr]k_(?:live|test)_[A-Za-z0-9]{10,}|sk-[A-Za-z0-9_-]{20,}|tskey-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})",
    ]
    .iter()
    .map(|re| Regex::new(re).expect("マスクの正規表現"))
    .collect()
});

/// でたらめな長い文字列の候補
static RANDOM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!("[A-Za-z0-9_-]{{{MIN_RANDOM_LEN},}}")).unwrap());

/// OpenSSH が出す公開鍵の指紋。SHA-256 を詰め物なしの Base64 にした 43 文字で、`/` と `+` を含む。
/// 長さが違うものは指紋ではないので、ほかの文字列と同じように調べる
static FINGERPRINT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bSHA256:[A-Za-z0-9+/]{43}(?:[^A-Za-z0-9+/=]|$)").unwrap());

/// パスワード、トークン、API キーらしい部分を [`MASK`] に置き換える。
/// 何度かけても結果は変わらない。隠すものが無ければ元の文字列をそのまま返す。
pub fn redact(text: &str) -> Cow<'_, str> {
    let out = known_shapes(text, false);
    let out = replace(out, &SHORT_NAME, |_, c| mask_value(c));
    let snapshot = out.clone();
    // 公開鍵の指紋 (sshd の `SHA256:…`) は秘密ではなく、誰の鍵かを追うのに要る。
    // 指紋は `/` や `+` を含むので、でたらめな並びの検査が途中から拾わないよう範囲で除く
    let fingerprints: Vec<_> = FINGERPRINT
        .find_iter(&snapshot)
        .map(|m| m.range())
        .collect();
    replace(out, &RANDOM, |before, c| {
        let m = c.get(0).unwrap();
        if fingerprints
            .iter()
            .any(|f| f.start <= m.start() && m.end() <= f.end)
        {
            return None;
        }
        looks_random(m.as_str(), before).then(|| MASK.to_owned())
    })
}

/// 形で秘密と分かるものだけを隠す。版、ハッシュ、監査の規則の名前 (`key=…`) のような、
/// 比べて使う事実の中の文字列に使う。でたらめな並びと、短い名前の値は隠さない。
pub fn redact_known(text: &str) -> Cow<'_, str> {
    known_shapes(text, true)
}

/// `facts` なら、秘密と同じ形でも、事実の中では秘密でないと分かるものを残す
fn known_shapes(text: &str, facts: bool) -> Cow<'_, str> {
    let mut out = Cow::Borrowed(text);
    for re in PREFIXED.iter() {
        out = replace(out, re, |before, c| {
            // コンテナのイメージのタグ (example.com/token-service:1.2)。版の変化を比べるのに使う
            let image_tag = facts && before.ends_with('/') && c["p"].ends_with(':');
            if image_tag {
                None
            } else {
                mask_value(c)
            }
        });
    }
    for re in WHOLE.iter() {
        out = replace(out, re, |_, c| {
            // OpenSSH の鍵の種類の名前 (sk-ssh-ed25519-cert-v01@openssh.com など)
            let key_type = facts && (c[0].starts_with("sk-ssh-") || c[0].starts_with("sk-ecdsa-"));
            (!key_type).then(|| MASK.to_owned())
        });
    }
    out
}

/// `(前置き)(値)` の値だけを隠す
fn mask_value(c: &Captures<'_>) -> Option<String> {
    let value = &c["v"];
    if value.starts_with('-') {
        return None;
    }
    let quote = value.chars().next().filter(|q| matches!(q, '"' | '\''));
    let masked = match quote {
        Some(q) => format!("{q}{MASK}{q}"),
        None => MASK.to_owned(),
    };
    let suffix = c.name("s").map_or("", |s| s.as_str());
    Some(format!("{}{masked}{suffix}", &c["p"]))
}

/// 一致した箇所を置き換える。`with` が `None` を返した箇所と、一致が無いときはそのまま。
fn replace<'a>(
    text: Cow<'a, str>,
    re: &Regex,
    mut with: impl FnMut(&str, &Captures<'_>) -> Option<String>,
) -> Cow<'a, str> {
    let mut changed = false;
    let replaced = re.replace_all(&text, |c: &Captures<'_>| {
        match with(&text[..c.get_match().start()], c) {
            Some(new) => {
                changed |= new != c[0];
                new
            }
            None => c[0].to_owned(),
        }
    });
    if changed {
        Cow::Owned(replaced.into_owned())
    } else {
        text
    }
}

/// 英数字の長い並びが、鍵やトークンのようなでたらめな文字列か。`before` はその直前までの文字列。
fn looks_random(word: &str, before: &str) -> bool {
    if before.ends_with("MD5:") {
        return false;
    }
    let has_digit = word.bytes().any(|b| b.is_ascii_digit());
    let has_alpha = word.bytes().any(|b| b.is_ascii_alphabetic());
    if !has_digit || !has_alpha {
        return false;
    }
    // 単語や数をつないだ名前 (`session-opened-for-user-2026`) は隠さない
    let is_plain = |part: &str| {
        part.bytes().all(|b| b.is_ascii_alphabetic()) || part.bytes().all(|b| b.is_ascii_digit())
    };
    if word.contains(['-', '_']) && word.split(['-', '_']).all(is_plain) {
        return false;
    }
    if is_uuid(word) {
        return false;
    }
    if word.bytes().all(|b| b.is_ascii_hexdigit()) && word.len() < MIN_HEX_LEN {
        return false;
    }
    entropy(word) >= MIN_ENTROPY
}

/// 8-4-4-4-12 の UUID。リクエストや資源の id として多く現れるので隠さない
fn is_uuid(word: &str) -> bool {
    let parts: Vec<&str> = word.split('-').collect();
    parts.len() == 5
        && parts
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(p, len)| p.len() == len && p.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// 1 文字あたりの情報量 (シャノンエントロピー、ビット)
fn entropy(word: &str) -> f64 {
    let mut counts = [0u32; 256];
    for b in word.bytes() {
        counts[b as usize] += 1;
    }
    let len = word.len() as f64;
    counts
        .iter()
        .filter(|&&n| n > 0)
        .map(|&n| {
            let p = f64::from(n) / len;
            -p * p.log2()
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 秘密の検査に引っかからないよう、試験用のでたらめな文字列は実行時に作る
    fn random(len: usize) -> String {
        const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                CHARS[(state % CHARS.len() as u64) as usize] as char
            })
            .collect()
    }

    /// `input` をマスクすると `expected` になり、もう一度かけても変わらない
    #[track_caller]
    fn check(input: &str, expected: &str) {
        let once = redact(input);
        assert_eq!(once, expected);
        assert_eq!(redact(&once), expected, "2 度かけたら変わった");
    }

    #[track_caller]
    fn unchanged(input: &str) {
        assert!(
            matches!(redact(input), Cow::Borrowed(_)),
            "変わってしまった: {}",
            redact(input)
        );
    }

    #[test]
    fn sudo_pro_attach() {
        let token = format!("C1{}", random(28));
        check(
            &format!("2026-12-02T09:01:00+09:00 auth.info sudo miru : TTY=/dev/pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/pro attach {token}"),
            "2026-12-02T09:01:00+09:00 auth.info sudo miru : TTY=/dev/pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/pro attach ***",
        );
        // 短くて、でたらめに見えないトークンでも隠す
        check(
            "COMMAND=/usr/bin/pro attach hunter2",
            "COMMAND=/usr/bin/pro attach ***",
        );
        check(
            "COMMAND=/usr/bin/ua attach --no-auto-enable hunter2",
            "COMMAND=/usr/bin/ua attach --no-auto-enable ***",
        );
        unchanged("COMMAND=/usr/bin/pro status");
    }

    #[test]
    fn command_line_options() {
        check(
            "mysql -u root --password hunter2 db",
            "mysql -u root --password *** db",
        );
        check(
            "mysql -u root --password=hunter2 db",
            "mysql -u root --password=*** db",
        );
        check("mysql -uroot -phunter2 db", "mysql -uroot -p*** db");
        check("mysqldump -h db -phunter2 x", "mysqldump -h db -p*** x");
        check("sshpass -p hunter2 ssh host", "sshpass -p *** ssh host");
        check(
            "docker login -u miru -p hunter2 ghcr.io",
            "docker login -u miru -p *** ghcr.io",
        );
        check(
            "curl -u miru:hunter2 https://example.com/",
            "curl -u miru:*** https://example.com/",
        );
        check(
            "tool --api-key abc123 --verbose",
            "tool --api-key *** --verbose",
        );
        check(
            "tailscale up --authkey=abc123",
            "tailscale up --authkey=***",
        );
        check(
            "tailscale up --auth-key abc123",
            "tailscale up --auth-key ***",
        );
        check("tool --token \"abc 123\" x", "tool --token \"***\" x");
        // 値を取らないオプションの次は隠さない
        check(
            "docker login --password-stdin -u miru ghcr.io",
            "docker login --password-stdin -u miru ghcr.io",
        );
    }

    #[test]
    fn key_value_pairs() {
        check("password=hunter2", "password=***");
        check("DB_PASSWORD=hunter2 ; next", "DB_PASSWORD=*** ; next");
        check("passwd: hunter2", "passwd: ***");
        check(
            r#"{"api_key": "abc123", "n": 1}"#,
            r#"{"api_key": "***", "n": 1}"#,
        );
        check("client_secret='abc 123'", "client_secret='***'");
        check(
            "AWS_SECRET_ACCESS_KEY=abc/123+x",
            "AWS_SECRET_ACCESS_KEY=***",
        );
        check("X-Auth-Token: abc123", "X-Auth-Token: ***");
        check(
            "GET /api?user=miru&access_token=abc123&page=2 HTTP/1.1",
            "GET /api?user=miru&access_token=***&page=2 HTTP/1.1",
        );
        check("GET /maps?key=abc123&q=tokyo", "GET /maps?key=***&q=tokyo");
        check(
            "GET /dl?file=a.zip&sig=abc123",
            "GET /dl?file=a.zip&sig=***",
        );
    }

    #[test]
    fn authorization_and_urls() {
        check("Authorization: Bearer abc123", "Authorization: Bearer ***");
        check(
            "Authorization: Basic bWlydTpodW50ZXIy",
            "Authorization: Basic ***",
        );
        check("authorization: abc123", "authorization: ***");
        check(
            "sent header bearer abcdefghij0123456789 to upstream",
            "sent header bearer *** to upstream",
        );
        check(
            "git clone https://miru:hunter2@example.com/repo.git",
            "git clone https://miru:***@example.com/repo.git",
        );
        check(
            "postgres://app:hunter2@db:5432/app",
            "postgres://app:***@db:5432/app",
        );
        unchanged("GET http://[2001:db8::1]:8080/a@b HTTP/1.1");
        unchanged("https://example.com:8443/path?x=1");
    }

    #[test]
    fn known_token_shapes() {
        for token in [
            format!("ghp_{}", random(36)),
            format!("github_pat_{}", random(40)),
            format!("glpat-{}", random(20)),
            format!("xoxb-{}-{}", "1234567890", random(12)),
            format!("sk-{}", random(40)),
            format!("tskey-auth-{}", random(20)),
            format!("AKIA{}", "ABCDEFGH23456789"),
            format!("eyJ{}.eyJ{}.{}", random(12), random(30), random(20)),
        ] {
            check(&format!("used {token} here"), "used *** here");
        }
        check(
            "-----BEGIN OPENSSH PRIVATE KEY----- b3BlbnNzaC1rZXk= -----END OPENSSH PRIVATE KEY----- tail",
            "*** tail",
        );
        check("-----BEGIN RSA PRIVATE KEY----- MIIEow", "***");
    }

    #[test]
    fn known_shapes_only() {
        for line in [
            "-w /etc/passwd -p wa -F key=identity",
            "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "ghcr.io/external-secrets/external-secrets:v0.9.1",
            "2.39-0ubuntu8.6+esm1~really1a2b3c4d5e6f7a8b9c0d",
        ] {
            assert_eq!(redact_known(line), line);
        }
        // ログでは、例外を作らずに隠す
        assert_eq!(redact("/token-service:1.2"), "/token-service:***");
        assert_eq!(redact_known("x --password hunter2"), "x --password ***");
        assert_eq!(redact_known(&format!("sk-{}", random(40))), MASK);
    }

    #[test]
    fn long_random_strings() {
        check(&format!("value {} end", random(24)), "value *** end");
        check(&format!("/hook/{}/run", random(40)), "/hook/***/run");
        // 16 進数は 32 文字から
        check("id 0123456789abcdef0123456789abcdef", "id ***");
        unchanged("commit 0123456789abcdef0123456789ab");
    }

    #[test]
    fn keeps_key_fingerprints_whole() {
        // 指紋は `/` や `+` で区切れて見える。区切りの後ろが 24 文字以上でも隠さない
        let tail = random(30);
        for fp in [
            format!("S7mTukjU0qO6/{tail}"),
            format!("/{}", random(42)),
            format!("{}+{}/ab", random(20), random(19)),
        ] {
            assert_eq!(fp.len(), 43);
            unchanged(&format!(
                "Accepted publickey for miru from 100.64.1.2 port 50000 ssh2: ED25519 SHA256:{fp}"
            ));
            unchanged(&format!("ssh2: RSA SHA256:{fp} extra"));
        }
        // 長さが指紋と違えば、SHA256: の後ろでも隠す
        check(&format!("SHA256:{}", random(60)), "SHA256:***");
        check(&format!("SHA256:abc/{}", random(30)), "SHA256:abc/***");
    }

    #[test]
    fn leaves_ordinary_lines_alone() {
        for line in [
            "2026-12-02T03:14:15.123456+09:00 kern.warning kernel: [UFW BLOCK] IN=ens3 OUT= MAC=52:54:00:12:34:56:fe:54:00:ab:cd:ef:08:00 SRC=203.0.113.5 DST=198.51.100.20 LEN=44 TOS=0x00 PREC=0x00 TTL=242 ID=54321 PROTO=TCP SPT=51234 DPT=3389 WINDOW=1024 RES=0x00 SYN URGP=0",
            "2026-12-02T09:00:00+09:00 auth.info sshd-session[1234]: Accepted publickey for miru from 100.64.1.2 port 50000 ssh2: ED25519 SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefg",
            "2026-12-02T09:00:05+09:00 auth.info sshd-session[1235]: Failed password for invalid user admin from 203.0.113.9 port 40000 ssh2",
            "2026-12-02T09:04:00+09:00 authpriv.alert sudo:     miru : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/id",
            "2026-12-02T09:01:00+09:00 authpriv.info sudo: pam_unix(sudo:session): session opened for user root(uid=0) by miru(uid=1000)",
            "2026-12-02T01:24:09.622041+09:00 auth.info sudo miru : TTY=/dev/pts/0 ; PWD=/home/miru ; USER=root ; COMMAND=/usr/bin/find /home/claude/ssh-keys -type f -name *.sh -exec chmod 0755 {} +",
            "2026-12-02T10:00:02+09:00 local5.info nginx-access: 2001:db8::10 - - [02/Dec/2026:10:00:01 +0900] \"GET /novels/?page=2 HTTP/2.0\" 200 5120 \"https://example.com/novels/\" \"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36\"",
            "GET /assets/index-4f3a9b2c.js HTTP/1.1",
            "GET /posts/how-to-set-up-nftables-on-ubuntu-2404 HTTP/1.1",
            "GET /items/123e4567-e89b-12d3-a456-426614174000 HTTP/1.1",
            "GET /reset-password/?lang=ja HTTP/1.1",
        ] {
            unchanged(line);
        }
    }
}
