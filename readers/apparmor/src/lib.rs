//! AppArmor が拒否した記録。Ubuntu などで、プロファイルの付いたプログラムが、許されていない
//! ファイル、通信、権限に触ると書かれる。
//!
//! auditd が動いていれば、その syslog のプラグイン (`audisp-syslog`) が auditd の形で書く。
//! プログラム名は `audispd` か `audisp-syslog` (SELinux のリーダーと同じ)。auditd が無ければ
//! カーネルが書く (`kernel: audit: type=1400 …`):
//!
//! ```text
//! type=AVC msg=audit(1796523600.123:456): apparmor="DENIED" operation="open" class="file" profile="/usr/sbin/nginx" name="/etc/shadow" pid=1234 comm="nginx" requested_mask="r" denied_mask="r" fsuid=33 ouid=0
//! ```
//!
//! 読むのは `DENIED` (止めた)、`KILLED` (プロセスごと止めた)、`ALLOWED` (complain のプロファイル
//! なので記録だけして通した) の 3 つ。プロファイルの読み込み (`STATUS`) や、許した操作の記録
//! (`AUDIT`) は扱わない。D-Bus の拒否は、dbus-daemon が `type=USER_AVC` で書く。
//!
//! 項目の名前と順は Linux の `security/apparmor` による。`name` と `comm` のような値は、空白、
//! 引用符、ASCII でない文字を含むと、引用符の無い 16 進数で書かれる。もとの文字に戻すが、
//! ファイルやプロセスの名前なので、外から来た文字列として扱う。

use std::sync::LazyLock;

use hell_mon_core::{redact, FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

pub const KIND: &str = "apparmor";

const MAX_TEXT: usize = 256;

/// 行の始まりから確かめる。ほかの記録 (sudo のコマンドなど) の中に書かれた、似た文は読まない
static HEAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^(?:(?:node=\S+ )?type=(?:AVC msg=audit\([\d.:]+\): |USER_AVC msg=audit\([\d.:]+\): [^']*msg=')|(?:\[\s*[\d.]+\] )?audit: type=(?:1400 audit\([\d.:]+\): |1107 audit\([\d.:]+\): [^']*msg='))apparmor="(DENIED|ALLOWED|KILLED)" (.*)$"#,
    )
    .unwrap()
});

/// `key="value"` か `key=value`。auditd が後ろに足す読みやすい値は、名前が大文字なので読まない
static KV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b([a-z_]+)=(?:"([^"]*)"|([^\s"'\x1d]+))"#).unwrap());

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "profile",
        ty: FieldType::String,
        description: "止めたプロファイルの名前 (/usr/sbin/nginx など)",
    },
    FieldSpec {
        name: "operation",
        ty: FieldType::String,
        description: "しようとした操作 (open、exec、capable、connect、dbus_method_call など)",
    },
    FieldSpec {
        name: "permission",
        ty: FieldType::String,
        description: "許されていなかった権限 (r、w、x、create、send など)",
    },
    FieldSpec {
        name: "comm",
        ty: FieldType::String,
        description: "拒否されたプロセスの名前 (nginx など)",
    },
    FieldSpec {
        name: "name",
        ty: FieldType::String,
        description: "対象の名前 (ファイルのパスなど)",
    },
    FieldSpec {
        name: "capability",
        ty: FieldType::String,
        description: "使おうとした特権 (net_admin、dac_override など)",
    },
    FieldSpec {
        name: "family",
        ty: FieldType::String,
        description: "通信の種類 (inet、inet6、unix、netlink など)",
    },
    FieldSpec {
        name: "sock_type",
        ty: FieldType::String,
        description: "ソケットの種類 (stream、dgram、raw など)",
    },
    FieldSpec {
        name: "peer",
        ty: FieldType::String,
        description: "相手のプロファイルか、つなごうとした先のアドレス",
    },
    FieldSpec {
        name: "info",
        ty: FieldType::String,
        description: "カーネルが添えた理由 (あるときだけ)",
    },
];

#[derive(Debug, Default, Clone, Copy)]
pub struct AppArmorParser;

impl Parser for AppArmorParser {
    fn id(&self) -> &'static str {
        KIND
    }

    fn version(&self) -> &'static str {
        "1"
    }

    fn programs(&self) -> &'static [&'static str] {
        &["audispd", "audisp-syslog", "kernel"]
    }

    fn matches(&self, rec: &Record<'_>) -> bool {
        self.programs().contains(&rec.env.program) && HEAD.is_match(rec.env.msg)
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let head = HEAD
            .captures(rec.env.msg)
            .ok_or_else(|| ParseError::new("AppArmor の拒否の行でない"))?;
        let rest = head.get(2).map_or("", |m| m.as_str());
        // 同じ名前が 2 度出たら、先に書かれたほうを使う
        let find = |name: &str| KV.captures_iter(rest).find(|kv| &kv[1] == name);
        let get = |name: &str| {
            find(name).map(|kv| match kv.get(2) {
                Some(quoted) => clip(quoted.as_str()),
                None => clip(&unhex(&kv[3])),
            })
        };
        let first = |names: &[&str]| names.iter().find_map(|name| get(name));

        let mut ev = LogEvent::from_record(rec, KIND);
        let complain = &head[1] == "ALLOWED";
        ev.action = Some(if complain { "allowed" } else { "denied" }.to_owned());
        ev.severity = if complain {
            Severity::Notice
        } else {
            Severity::Warn
        };
        for (attr, value) in [
            // 重ねたプロファイルと D-Bus では label に入る
            ("profile", first(&["profile", "label"])),
            ("operation", get("operation")),
            (
                "permission",
                first(&[
                    "denied_mask",
                    "denied",
                    "requested_mask",
                    "requested",
                    "mask",
                ]),
            ),
            ("comm", get("comm")),
            ("name", get("name")),
            ("capability", get("capname")),
            ("family", get("family")),
            ("sock_type", get("sock_type")),
            ("peer", first(&["peer", "peer_label", "faddr", "peer_addr"])),
            ("info", get("info")),
        ] {
            if let Some(value) = value {
                ev.attr(attr, value);
            }
        }
        // つなごうとした先のポートか、開こうとした自分のポート。数字だけの値を 16 進数と読まない
        let port = match get("operation").as_deref() {
            Some("bind" | "listen") => find("lport"),
            _ => find("fport"),
        };
        ev.dst_port = port.and_then(|kv| kv.get(3)?.as_str().parse().ok());
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// 引用符の無い値が 16 進数なら、もとの文字に戻す。制御文字は `\n` のような見える形にする。
/// 行を取り込む前の、秘密を隠す処理は 16 進数の中を見られないので、戻してからもう 1 度隠す
fn unhex(value: &str) -> String {
    let digits = value.as_bytes();
    let bytes: Option<Vec<u8>> = (digits.len().is_multiple_of(2) && !digits.is_empty())
        .then(|| {
            digits
                .chunks(2)
                .map(|pair| Some(hex(pair[0])? << 4 | hex(pair[1])?))
                .collect()
        })
        .flatten();
    let Some(bytes) = bytes else {
        return value.to_owned();
    };
    let mut text = String::new();
    for c in String::from_utf8_lossy(&bytes).chars() {
        if c.is_control() {
            text.extend(c.escape_default());
        } else {
            text.push(c);
        }
    }
    redact(&text).into_owned()
}

/// audit は大文字の 16 進数で書く
fn hex(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_names_become_text() {
        assert_eq!(unhex("2F746D702F612062"), "/tmp/a b");
        assert_eq!(unhex("E697A5E69CAC"), "日本");
        // 改行は、行の続きに見えないように書く
        assert_eq!(unhex("610A62"), "a\\nb");
        // 16 進数でないものと、小文字や半端な長さはそのまま
        for plain in ["none", "abc", "2f74", "2F7", "(null)"] {
            assert_eq!(unhex(plain), plain);
        }
        // 壊れた UTF-8 でも止まらない
        assert_eq!(unhex("FF41"), "\u{fffd}A");
    }

    #[test]
    fn secrets_in_hex_names_are_hidden() {
        let hex: String = "/tmp/x password=hunter2hunter2"
            .bytes()
            .map(|b| format!("{b:02X}"))
            .collect();
        assert!(!unhex(&hex).contains("hunter2"));
    }
}
