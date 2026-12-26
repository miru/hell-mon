//! SELinux が拒否した記録 (AVC)。RHEL 系で SELinux が enforcing のとき、Web サーバーなどが
//! 許されていないファイルやポートに触ると書かれる。
//!
//! auditd が動いていれば、その syslog のプラグイン (`audisp-syslog`) が auditd の形で書く。
//! このときのプログラム名は、facility を既定の user から変えていれば `audispd` になる (Ansible の
//! `logsource_auditd` は local6 にする)。変えていなければ `audisp-syslog`。
//! auditd が無ければカーネルが書く (`kernel: audit: type=1400 …`):
//!
//! ```text
//! type=AVC msg=audit(1796523600.123:456): avc:  denied  { read } for  pid=1234 comm="httpd" name="index.html" dev="dm-0" ino=12345 scontext=system_u:system_r:httpd_t:s0 tcontext=unconfined_u:object_r:user_home_t:s0 tclass=file permissive=0
//! ```
//!
//! `avc:  denied` の行だけを読み、auditd のほかの記録は扱わない。`permissive=1` は、拒否する
//! 決まりに当たったが permissive なので通したもの。`comm` や `name` は、そのプロセスや
//! ファイルの名前なので、外から来た文字列として扱う。

use std::sync::LazyLock;

use hell_mon_core::{FieldSpec, FieldType, LogEvent, ParseError, Parser, Record, Severity};
use regex::Regex;

pub const KIND: &str = "selinux";

const MAX_TEXT: usize = 256;

/// `avc:  denied  { read write } for  …`
static AVC: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"avc:\s+denied\s+\{\s*([^}]*?)\s*\}\s+for\s+(.*)$").unwrap());

/// `key=value` か `key="value"`。値に空白を含むものは引用符で囲まれる
static KV: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"([a-z_]+)=("[^"]*"|[^\s\x1d]+)"#).unwrap());

const FIELDS: &[FieldSpec] = &[
    FieldSpec {
        name: "permission",
        ty: FieldType::String,
        description: "拒否した操作 (read、write、name_connect など。空白区切り)",
    },
    FieldSpec {
        name: "comm",
        ty: FieldType::String,
        description: "拒否されたプロセスの名前 (httpd など)",
    },
    FieldSpec {
        name: "source_type",
        ty: FieldType::String,
        description: "プロセスの SELinux のタイプ (httpd_t など)",
    },
    FieldSpec {
        name: "target_type",
        ty: FieldType::String,
        description: "触ろうとした対象のタイプ (user_home_t など)",
    },
    FieldSpec {
        name: "tclass",
        ty: FieldType::String,
        description: "対象の種類 (file、dir、tcp_socket など)",
    },
    FieldSpec {
        name: "name",
        ty: FieldType::String,
        description: "対象の名前 (ファイル名など)",
    },
    FieldSpec {
        name: "path",
        ty: FieldType::String,
        description: "対象のパス (分かるときだけ)",
    },
    FieldSpec {
        name: "permissive",
        ty: FieldType::Bool,
        description: "true なら permissive なので拒否せずに通した",
    },
];

#[derive(Debug, Default, Clone, Copy)]
pub struct SelinuxParser;

impl Parser for SelinuxParser {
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
        self.programs().contains(&rec.env.program) && AVC.is_match(rec.env.msg)
    }

    fn parse(&self, rec: &Record<'_>) -> Result<Vec<LogEvent>, ParseError> {
        let c = AVC
            .captures(rec.env.msg)
            .ok_or_else(|| ParseError::new("AVC の拒否の行でない"))?;
        let mut ev = LogEvent::from_record(rec, KIND);
        ev.action = Some("denied".to_owned());
        ev.attr("permission", clip(&c[1]));

        let mut permissive = false;
        for kv in KV.captures_iter(&c[2]) {
            let value = kv[2].trim_matches('"');
            match &kv[1] {
                "comm" => {
                    ev.attr("comm", clip(value));
                }
                "name" => {
                    ev.attr("name", clip(value));
                }
                "path" => {
                    ev.attr("path", clip(value));
                }
                "tclass" => {
                    ev.attr("tclass", clip(value));
                }
                "scontext" => {
                    if let Some(t) = context_type(value) {
                        ev.attr("source_type", clip(t));
                    }
                }
                "tcontext" => {
                    if let Some(t) = context_type(value) {
                        ev.attr("target_type", clip(t));
                    }
                }
                "permissive" => permissive = value == "1",
                // ポートへの接続 (name_connect、name_bind) は、宛先ポートとして入れる
                "dest" | "src" => {
                    if let Ok(port) = value.parse::<u16>() {
                        ev.dst_port = Some(port);
                    }
                }
                _ => {}
            }
        }
        ev.attr("permissive", permissive);
        ev.severity = if permissive {
            Severity::Notice
        } else {
            Severity::Warn
        };
        Ok(vec![ev])
    }

    fn fields(&self) -> &'static [FieldSpec] {
        FIELDS
    }
}

/// `system_u:system_r:httpd_t:s0` の 3 つ目 (タイプ)
fn context_type(context: &str) -> Option<&str> {
    context.split(':').nth(2).filter(|t| !t.is_empty())
}

fn clip(s: &str) -> String {
    s.chars().take(MAX_TEXT).collect()
}
