//! HTTPS のための証明書と秘密鍵。
//!
//! 証明書と鍵は PEM のファイルで、場所は設定の `[server.tls]` に書く。使う人が用意したもの
//! (`tailscale cert`、Let's Encrypt、自分の認証局) でも、`hell-mon tls generate` が作る
//! 自己署名のものでもよい。秘密鍵の中身は、画面にもログにも出さない。

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use anyhow::{bail, Context as _, Result};
use axum_server::tls_rustls::RustlsConfig;
use rustls_pki_types::pem::PemObject as _;
use rustls_pki_types::CertificateDer;
use sha2::{Digest as _, Sha256};

/// 証明書と秘密鍵のファイルの場所
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// 証明書を読み直すかどうかを見に行く間隔
const WATCH_INTERVAL: Duration = Duration::from_secs(30);

impl TlsFiles {
    /// 証明書と鍵を読む。鍵がほかの人にも読める置き方なら断る
    fn read(&self) -> Result<(Vec<u8>, Vec<u8>)> {
        check_key_permissions(&self.key)?;
        let cert = std::fs::read(&self.cert)
            .with_context(|| format!("証明書 {} を読めない", self.cert.display()))?;
        let key = std::fs::read(&self.key)
            .with_context(|| format!("秘密鍵 {} を読めない", self.key.display()))?;
        Ok((cert, key))
    }

    /// HTTPS の設定を作る。`http1_only` なら HTTP/2 を名乗らない
    pub async fn load(&self, http1_only: bool) -> Result<RustlsConfig> {
        // reqwest と同じ暗号の実装を使う。すでに決まっていれば何もしない
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (cert, key) = self.read()?;
        let tls = RustlsConfig::from_pem(cert, key).await.with_context(|| {
            format!(
                "証明書 {} と秘密鍵 {} を使えない (PEM の形式で、対になっていること)",
                self.cert.display(),
                self.key.display()
            )
        })?;
        if http1_only {
            let mut config = (*tls.get_inner()).clone();
            config.alpn_protocols = vec![b"http/1.1".to_vec()];
            tls.reload_from_config(Arc::new(config));
        }
        Ok(tls)
    }

    fn modified(&self) -> Option<(SystemTime, SystemTime)> {
        let at = |p: &Path| std::fs::metadata(p).and_then(|m| m.modified()).ok();
        Some((at(&self.cert)?, at(&self.key)?))
    }

    /// ファイルが新しくなったら読み直し続ける (証明書の更新で `serve` を起動し直さなくて済む)。
    /// 読み直せなければ、前の証明書のまま動き続ける
    pub async fn watch(self, config: RustlsConfig, http1_only: bool) {
        let mut seen = self.modified();
        loop {
            tokio::time::sleep(WATCH_INTERVAL).await;
            let now = self.modified();
            if now.is_none() || now == seen {
                continue;
            }
            seen = now;
            match self.load(http1_only).await {
                Ok(new) => {
                    config.reload_from_config(new.get_inner());
                    tracing::info!(
                        "証明書 {} が新しくなったので読み直した",
                        self.cert.display()
                    );
                }
                Err(e) => tracing::error!(
                    "新しい証明書 {} を読み直せない。前の証明書のまま動く: {e:#}",
                    self.cert.display()
                ),
            }
        }
    }

    /// 証明書 (鎖の先頭) の SHA-256 のフィンガープリント。ブラウザが出すものと見比べられる
    pub fn fingerprint(&self) -> Result<String> {
        let pem = std::fs::read(&self.cert)
            .with_context(|| format!("証明書 {} を読めない", self.cert.display()))?;
        let der = CertificateDer::from_pem_slice(&pem)
            .map_err(|e| anyhow::anyhow!("証明書 {} を読めない: {e}", self.cert.display()))?;
        Ok(fingerprint(&der))
    }
}

fn fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

#[cfg(unix)]
fn check_key_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    let meta =
        std::fs::metadata(path).with_context(|| format!("秘密鍵 {} を読めない", path.display()))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        bail!(
            "秘密鍵 {} がほかの人にも読める ({mode:03o})。chmod 600 で持ち主だけが読めるようにすること",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

/// 作った自己署名の証明書
pub struct Generated {
    pub cert_pem: String,
    /// 秘密鍵。ファイルに書くだけで、表示しない
    key_pem: String,
    pub fingerprint: String,
    pub names: Vec<String>,
    pub days: u32,
}

/// 自己署名の証明書と秘密鍵 (ECDSA P-256) を作る。`names` は証明書に書く名前とアドレス
pub fn generate(names: &[String], days: u32) -> Result<Generated> {
    let mut unique: Vec<String> = Vec::new();
    for name in names {
        let name = name.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        let wildcard = name.parse::<IpAddr>().is_ok_and(|ip| ip.is_unspecified());
        if !name.is_empty() && !wildcard && !unique.contains(&name) {
            unique.push(name);
        }
    }
    if unique.is_empty() {
        bail!("証明書に書く名前が 1 つも無い");
    }
    if !(1..=825).contains(&days) {
        bail!("--days は 1 から 825 (これより長い証明書は、macOS や iOS が受け付けない)");
    }
    let mut params = rcgen::CertificateParams::new(unique.clone())
        .context("証明書に書けない名前がある (名前は ASCII で書く)")?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "hell-mon");
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(days.into());
    params.is_ca = rcgen::IsCa::ExplicitNoCa;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let key = rcgen::KeyPair::generate().context("秘密鍵を作れない")?;
    let cert = params.self_signed(&key).context("証明書を作れない")?;
    Ok(Generated {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
        fingerprint: fingerprint(cert.der()),
        names: unique,
        days,
    })
}

impl Generated {
    /// ファイルに書く。秘密鍵は持ち主だけが読める。`force` でなければ、すでにあるファイルは書き換えない
    pub fn write(&self, files: &TlsFiles, force: bool) -> Result<()> {
        if !force {
            for path in [&files.cert, &files.key] {
                if path.exists() {
                    bail!(
                        "{} がすでにある。作り直すなら --force を付ける",
                        path.display()
                    );
                }
            }
        }
        for path in [&files.cert, &files.key] {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)
                    .with_context(|| format!("フォルダ {} を作れない", dir.display()))?;
            }
        }
        write_file(&files.key, self.key_pem.as_bytes(), 0o600)?;
        write_file(&files.cert, self.cert_pem.as_bytes(), 0o644)?;
        Ok(())
    }
}

/// 別の名前で書いてから置き換える (読み直しの途中で、半分だけのファイルを見せない)
fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    use std::io::Write as _;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".new");
    let tmp = PathBuf::from(tmp);
    let _ = std::fs::remove_file(&tmp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(&tmp)
        .with_context(|| format!("{} に書けない", tmp.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path).with_context(|| format!("{} に書けない", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn generated_pair_loads_and_guards_the_key() {
        let dir = tempfile::tempdir().unwrap();
        let files = TlsFiles {
            cert: dir.path().join("tls/cert.pem"),
            key: dir.path().join("tls/key.pem"),
        };
        let names = [
            "localhost".to_string(),
            "127.0.0.1".into(),
            "[::1]".into(),
            "0.0.0.0".into(),
            "Mac.Example.ts.net".into(),
            "localhost".into(),
        ];
        let made = generate(&names, 365).unwrap();
        assert_eq!(
            made.names,
            ["localhost", "127.0.0.1", "::1", "mac.example.ts.net"]
        );
        made.write(&files, false).unwrap();
        // すでにあれば書き換えない
        assert!(generate(&names, 365).unwrap().write(&files, false).is_err());
        assert_eq!(files.fingerprint().unwrap(), made.fingerprint);
        assert_eq!(made.fingerprint.len(), 32 * 3 - 1);
        let alpn = |tls: RustlsConfig| tls.get_inner().alpn_protocols.clone();
        assert_eq!(alpn(files.load(false).await.unwrap()).len(), 2);
        assert_eq!(alpn(files.load(true).await.unwrap()), [b"http/1.1"]);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&files.key), 0o600);
            // ほかの人にも読める鍵は使わない
            std::fs::set_permissions(&files.key, std::fs::Permissions::from_mode(0o644)).unwrap();
            let err = files.load(false).await.unwrap_err().to_string();
            assert!(err.contains("chmod 600"), "{err}");
        }
    }

    #[test]
    fn rejects_bad_requests() {
        assert!(generate(&[], 365).is_err());
        assert!(generate(&["0.0.0.0".into()], 365).is_err());
        assert!(generate(&["localhost".into()], 0).is_err());
        assert!(generate(&["localhost".into()], 826).is_err());
    }
}
