//! OpenSSH Certificate Authorities and bastion host keypair loaded at boot.

use std::sync::Arc;
use std::time::Duration;

use pyle_ca::{SshCertificateAuthority, SshTrustStore};
use r2e::prelude::*;
use ssh_key::{Certificate, PrivateKey, PublicKey};

use crate::config::PyleSettings;

/// Holds the active OpenSSH CAs and bastion host key when `pyle.ssh.enabled`
/// is `true`. When disabled, `enabled()` is `false` and no keys are loaded.
#[derive(Clone, Default)]
pub struct SshCa {
    inner: Option<Arc<LoadedSshCa>>,
}

pub struct LoadedSshCa {
    /// Signs short-lived user OpenSSH certificates (`POST /api/v1/ssh/certs`).
    pub user_ca: SshCertificateAuthority,
    /// Verifies user OpenSSH certificates (active `user_ca` + rotated `trusted`).
    pub user_trust: SshTrustStore,
    /// Maximum / default lifetime of issued user SSH certificates.
    pub user_cert_ttl: Duration,
    /// Signs ephemeral per-session upstream OpenSSH certificates (`TrustedUserCAKeys`).
    pub upstream_ca: SshCertificateAuthority,
    /// Lifetime of ephemeral upstream OpenSSH certificates.
    pub upstream_cert_ttl: Duration,
    /// Optional Host CA verifying target host certificates.
    pub host_ca: Option<SshTrustStore>,
    /// Public key line of `host_ca`, advertised in `GET /api/v1/ssh/ca`.
    pub host_ca_public_key: Option<String>,
    /// Bastion's own SSH server private key.
    pub bastion_host_key: PrivateKey,
    /// Optional OpenSSH host certificate for the bastion's host key.
    pub bastion_host_cert: Option<Certificate>,
    /// Bastion's public key line (`ssh-ed25519 AAAA...`) for `known_hosts`.
    pub bastion_public_key: String,
}

impl SshCa {
    pub fn disabled() -> Self {
        Self { inner: None }
    }

    pub fn enabled(&self) -> bool {
        self.inner.is_some()
    }

    pub fn get(&self) -> Option<&Arc<LoadedSshCa>> {
        self.inner.as_ref()
    }

    pub fn load(settings: &PyleSettings) -> Result<Self, String> {
        let ssh = &settings.ssh;
        if !ssh.enabled {
            return Ok(Self::disabled());
        }

        let user_key_src = ssh
            .user_ca
            .key
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .ok_or("pyle.ssh.user_ca.key is required when pyle.ssh.enabled is true")?;
        let user_key_raw = crate::pem_source::read(user_key_src, "pyle.ssh.user_ca.key")?;
        let user_ca = SshCertificateAuthority::from_openssh(&user_key_raw)
            .map_err(|e| format!("pyle.ssh.user_ca.key: {e}"))?;

        let mut trusted_keys = vec![user_ca.public_key().clone()];
        for (idx, extra) in ssh.user_ca.trusted.iter().enumerate() {
            let text = read_openssh_line(extra, &format!("pyle.ssh.user_ca.trusted[{idx}]"))?;
            let pk = PublicKey::from_openssh(text.trim())
                .map_err(|e| format!("pyle.ssh.user_ca.trusted[{idx}]: {e}"))?;
            trusted_keys.push(pk);
        }
        let user_trust = SshTrustStore::from_public_keys(trusted_keys)
            .map_err(|e| format!("pyle.ssh.user_ca: {e}"))?;

        let upstream_key_src = ssh
            .upstream_ca
            .key
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .ok_or("pyle.ssh.upstream_ca.key is required when pyle.ssh.enabled is true")?;
        let upstream_key_raw =
            crate::pem_source::read(upstream_key_src, "pyle.ssh.upstream_ca.key")?;
        let upstream_ca = SshCertificateAuthority::from_openssh(&upstream_key_raw)
            .map_err(|e| format!("pyle.ssh.upstream_ca.key: {e}"))?;

        let bastion_key_src = ssh
            .listener
            .host_key
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .ok_or("pyle.ssh.listener.host_key is required when pyle.ssh.enabled is true")?;
        let bastion_key_raw =
            crate::pem_source::read(bastion_key_src, "pyle.ssh.listener.host_key")?;
        let bastion_host_key = PrivateKey::from_openssh(&bastion_key_raw)
            .map_err(|e| format!("pyle.ssh.listener.host_key: {e}"))?;
        if bastion_host_key.is_encrypted() {
            return Err("pyle.ssh.listener.host_key must not be passphrase-encrypted".into());
        }
        let bastion_public_key = bastion_host_key
            .public_key()
            .to_openssh()
            .map_err(|e| format!("pyle.ssh.listener.host_key: {e}"))?;

        let bastion_host_cert = match ssh.listener.host_cert.as_deref() {
            Some(src) => {
                let raw = read_openssh_line(src, "pyle.ssh.listener.host_cert")?;
                let cert = Certificate::from_openssh(raw.trim())
                    .map_err(|e| format!("pyle.ssh.listener.host_cert: {e}"))?;
                Some(cert)
            }
            None => None,
        };

        let (host_ca, host_ca_public_key) = match ssh.host_ca.pub_key.as_deref() {
            Some(src) => {
                let raw = read_openssh_line(src, "pyle.ssh.host_ca.pub_key")?;
                let lines: Vec<&str> = raw
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with('#'))
                    .collect();
                let store = SshTrustStore::from_openssh_keys(lines.iter().copied())
                    .map_err(|e| format!("pyle.ssh.host_ca.pub_key: {e}"))?;
                let first = lines.first().copied().map(str::to_owned);
                (Some(store), first)
            }
            None => (None, None),
        };

        Ok(Self {
            inner: Some(Arc::new(LoadedSshCa {
                user_ca,
                user_trust,
                user_cert_ttl: Duration::from_secs(ssh.user_ca.cert_ttl_secs.get()),
                upstream_ca,
                upstream_cert_ttl: Duration::from_secs(ssh.upstream_ca.cert_ttl_secs.get()),
                host_ca,
                host_ca_public_key,
                bastion_host_key,
                bastion_host_cert,
                bastion_public_key,
            })),
        })
    }
}

/// Reads an OpenSSH public key or certificate line: either inline (starts with
/// a known OpenSSH key type prefix) or from a file path.
pub(crate) fn read_openssh_line(value: &str, what: &str) -> Result<String, String> {
    let trimmed = value.trim_start();
    let inline = trimmed.starts_with("ssh-")
        || trimmed.starts_with("ecdsa-sha2-")
        || trimmed.starts_with("sk-ssh-")
        || trimmed.starts_with("sk-ecdsa-");
    if inline {
        Ok(value.to_owned())
    } else {
        std::fs::read_to_string(value).map_err(|e| format!("{what} {value}: {e}"))
    }
}

#[producer]
pub async fn load_ssh_ca(settings: PyleSettings) -> Result<SshCa, BootError> {
    SshCa::load(&settings).map_err(BootError::from)
}
