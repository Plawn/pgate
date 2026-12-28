//! Machine policy. Read once per process from a fixed administrator-controlled path.
use crate::{Result, fail, store::KeyStore};
use base64::{Engine, engine::general_purpose::STANDARD};
use ring::signature::{ED25519, UnparsedPublicKey};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read},
    path::Path,
    sync::OnceLock,
};

#[cfg(target_os = "macos")]
const PATH: &str = "/Library/Preferences/pyle/policy.json";
#[cfg(windows)]
const PATH: &str = r"C:\Program Files\pyle\policy.json";
#[cfg(all(unix, not(target_os = "macos")))]
const PATH: &str = "/etc/pyle/policy.json";

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Policy {
    allow_file_credentials: bool,
    pub require_hardware_key: bool,
    pub require_user_verification: bool,
    /// Require a separate scoped certificate for every agent lease.
    pub require_agent_delegation: bool,
    pub stop_on_lock: bool,
    pub max_lifetime_secs: Option<u64>,
    trusted_signers: Option<Vec<String>>,
    /// Require an MDM-deployed machine certificate when enrolling or renewing.
    pub require_mdm_cert: bool,
    /// Optional subject summary / label substring used to select the MDM machine certificate.
    pub mdm_cert_label: Option<String>,
    /// Optional issuer CN substring used to select the MDM machine certificate.
    pub mdm_cert_issuer_cn: Option<String>,
}

impl Policy {
    fn parse(bytes: &[u8]) -> io::Result<Self> {
        let p: Self = serde_json::from_slice(bytes).map_err(io::Error::other)?;
        if p.max_lifetime_secs
            .is_some_and(|s| !(1..=86400).contains(&s))
        {
            return Err(io::Error::other("agent lifetime outside 1..86400 seconds"));
        }
        if let Some(keys) = &p.trusted_signers
            && (keys.is_empty() || keys.iter().any(|key| public_key(key).is_none()))
        {
            return Err(io::Error::other(
                "expected Ed25519 signing public keys (base64 SPKI)",
            ));
        }
        Ok(p)
    }

    fn load(path: &Path) -> io::Result<Self> {
        let local_bytes = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Ok(meta) => {
                if !meta.is_file() || meta.len() > 65536 {
                    return Err(io::Error::other(
                        "expected a regular policy file up to 64 KiB",
                    ));
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    let parent = path
                        .parent()
                        .ok_or_else(|| io::Error::other("missing policy directory"))?
                        .symlink_metadata()?;
                    if !parent.is_dir()
                        || [meta, parent]
                            .iter()
                            .any(|m| m.uid() != 0 || m.mode() & 0o022 != 0)
                    {
                        return Err(io::Error::other(
                            "policy directory and file must be protected and owned by root",
                        ));
                    }
                }
                Some(fs::read(path)?)
            }
            Err(e) => return Err(e),
        };

        #[cfg(target_os = "macos")]
        let managed_bytes = macos_managed_preferences::load_forced()?;
        #[cfg(not(target_os = "macos"))]
        let managed_bytes: Option<Vec<u8>> = None;

        match (local_bytes, managed_bytes) {
            (None, None) => Ok(Self {
                allow_file_credentials: true,
                ..Self::default()
            }),
            (Some(local), None) => Self::parse(&local),
            (None, Some(managed)) => Self::parse(&managed),
            (Some(local), Some(managed)) => {
                // Merge MDM managed preferences on top of the local policy so a
                // partial .mobileconfig never drops existing local restrictions
                // (such as `trusted_signers`).
                let mut base: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_slice(&local).map_err(io::Error::other)?;
                let overlay: serde_json::Map<String, serde_json::Value> =
                    serde_json::from_slice(&managed).map_err(io::Error::other)?;
                for (k, v) in overlay {
                    base.insert(k, v);
                }
                let merged = serde_json::to_vec(&serde_json::Value::Object(base))
                    .map_err(io::Error::other)?;
                Self::parse(&merged)
            }
        }
    }

    pub(crate) fn check_token(&self, file: bool) -> Result<()> {
        if file && !self.allow_file_credentials {
            return Err(fail("machine policy forbids file tokens"));
        }
        Ok(())
    }

    pub(crate) fn check(&self, key: KeyStore, file_token: bool) -> Result<()> {
        if !self.allow_file_credentials && (key == KeyStore::File || file_token) {
            return Err(fail("machine policy forbids file credentials"));
        }
        if self.require_hardware_key && !matches!(key, KeyStore::Tpm | KeyStore::SecureEnclave) {
            return Err(fail("machine policy requires TPM or Secure Enclave"));
        }
        Ok(())
    }

    pub(crate) fn verify(&self, path: &Path, role: &str) -> io::Result<()> {
        let Some(keys) = &self.trusted_signers else {
            return Ok(());
        };
        let sig = path.with_added_extension("sig");
        let m = sig
            .symlink_metadata()
            .map_err(|_| io::Error::other("missing executable signature"))?;
        if !m.is_file() || m.len() != 64 {
            return Err(io::Error::other("invalid signature file"));
        }
        let mut signature = [0; 64];
        fs::File::open(sig)?.read_exact(&mut signature)?;
        let message = signing_message(path, role)?;
        if !keys.iter().filter_map(|s| public_key(s)).any(|key| {
            UnparsedPublicKey::new(&ED25519, key)
                .verify(&message, &signature)
                .is_ok()
        }) {
            return Err(io::Error::other(
                "untrusted executable or wrong signature role",
            ));
        }
        Ok(())
    }
}

fn public_key(encoded: &str) -> Option<[u8; 32]> {
    let der = STANDARD.decode(encoded).ok()?;
    der.strip_prefix(&[48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0])?
        .try_into()
        .ok()
}

fn signing_message(path: &Path, role: &str) -> io::Result<Vec<u8>> {
    let mut file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("expected executable file"));
    }
    let mut hash = Sha256::new();
    let mut buf = vec![0; 32768];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
    }
    let mut message = format!("pyle-v1:{role}\n").into_bytes();
    message.extend_from_slice(&hash.finalize());
    Ok(message)
}

// A malformed or unreadable policy must never silently select the other policy.
fn installed_path<'a>(current: &'a Path, legacy: &'a Path) -> io::Result<&'a Path> {
    match current.symlink_metadata() {
        Ok(_) => Ok(current),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(legacy),
        Err(e) => Err(e),
    }
}

#[test]
fn legacy_policy_is_used_until_a_new_policy_is_installed() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir.path().join("old");
    let new = dir.path().join("new");
    fs::write(&old, "{}").unwrap();
    assert_eq!(installed_path(&new, &old).unwrap(), old);
    fs::write(&new, "broken").unwrap();
    assert_eq!(installed_path(&new, &old).unwrap(), new);
    assert!(Policy::load(&new).is_err());
}

pub(crate) fn policy() -> Result<&'static Policy> {
    static MANAGED: OnceLock<std::result::Result<Policy, String>> = OnceLock::new();
    MANAGED
        .get_or_init(|| {
            let legacy = PATH.replace("pyle", "pgate");
            let path = installed_path(Path::new(PATH), Path::new(&legacy))
                .map_err(|e| format!("{PATH}: {e}"))?;
            Policy::load(path).map_err(|e| format!("{}: {e}", path.display()))
        })
        .as_ref()
        .map_err(|s| fail(s.clone()))
}

/// Validate the CLI or embedded client against the configured application signers.
pub fn verify_application() -> Result<()> {
    verify_self("application")
}

pub(crate) fn verify_self(role: &str) -> Result<()> {
    let p = policy()?;
    if p.trusted_signers.is_some() {
        std::env::current_exe()
            .and_then(|path| p.verify(&path, role))
            .map_err(|e| fail(e.to_string()))?;
    }
    Ok(())
}

/// Reads MDM-enforced macOS Managed Preferences from
/// `/Library/Managed Preferences/com.pyle.policy.plist` (written by macOS MDM
/// profile installation, owned by root:wheel). Both binary and XML plists are
/// converted safely to JSON via `/usr/bin/plutil` without any `unsafe` FFI.
#[cfg(target_os = "macos")]
mod macos_managed_preferences {
    use std::io;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;
    use std::process::Command;

    const MANAGED_PLIST: &str = "/Library/Managed Preferences/com.pyle.policy.plist";

    pub(super) fn load_forced() -> io::Result<Option<Vec<u8>>> {
        let path = super::installed_path(
            Path::new(MANAGED_PLIST),
            Path::new("/Library/Managed Preferences/com.pgate.policy.plist"),
        )?;
        let meta = match path.symlink_metadata() {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        };
        if !meta.is_file() || meta.len() > 65536 {
            return Err(io::Error::other(
                "expected a regular managed preferences plist up to 64 KiB",
            ));
        }
        let parent = path
            .parent()
            .ok_or_else(|| io::Error::other("missing managed preferences directory"))?
            .symlink_metadata()?;
        if !parent.is_dir()
            || [meta, parent]
                .iter()
                .any(|m| m.uid() != 0 || m.mode() & 0o022 != 0)
        {
            return Err(io::Error::other(
                "managed preferences directory and plist must be owned by root and not writable by group/other",
            ));
        }
        let output = Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(path)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "plutil failed to parse {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        Ok(Some(output.stdout))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn managed_storage_rejects_downgrade_and_invalid_settings() {
        let p = Policy::parse(br#"{"require_hardware_key":true}"#).unwrap();
        assert!(p.check(KeyStore::Memory, false).is_err());
        assert!(p.check(KeyStore::File, false).is_err());
        assert!(p.check(KeyStore::SecureEnclave, true).is_err());
        assert!(p.check(KeyStore::Tpm, false).is_ok());
        assert!(
            Policy::parse(b"{}")
                .unwrap()
                .check(KeyStore::File, false)
                .is_err()
        );
        for bad in [
            r#"{"trusted_signers":[]}"#,
            r#"{"trusted_signers":["invalid"]}"#,
            r#"{"max_lifetime_secs":0}"#,
            r#"{"require_hardware_keys":true}"#,
        ] {
            assert!(Policy::parse(bad.as_bytes()).is_err())
        }
    }

    #[test]
    fn signature_binds_binary_and_role() {
        use ring::signature::{Ed25519KeyPair, KeyPair};
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut der = vec![48, 42, 48, 5, 6, 3, 43, 101, 112, 3, 33, 0];
        der.extend_from_slice(key.public_key().as_ref());
        let policy = Policy::parse(
            serde_json::json!({"trusted_signers":[STANDARD.encode(der)]})
                .to_string()
                .as_bytes(),
        )
        .unwrap();
        let dir = std::env::temp_dir().join(crate::oidc::random_token(18).unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("app");
        fs::write(&path, b"build-a").unwrap();
        assert!(policy.verify(&path, "application").is_err());
        let sig = key.sign(&signing_message(&path, "application").unwrap());
        fs::write(dir.join("app.sig"), sig.as_ref()).unwrap();
        policy.verify(&path, "application").unwrap();
        assert!(policy.verify(&path, "agent").is_err());
        fs::write(&path, b"build-b").unwrap();
        assert!(policy.verify(&path, "application").is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
