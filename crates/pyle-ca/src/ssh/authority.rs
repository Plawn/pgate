//! OpenSSH Certificate Authority: key generation and certificate signing.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pyle_common::Identity;
use ssh_key::certificate::{Builder, CertType};
use ssh_key::{Algorithm, LineEnding, PrivateKey, PublicKey};

use super::extension::{self, SSH_IDENTITY_EXTENSION};
use crate::CaError;
use crate::authority::CLOCK_SKEW;

/// A freshly generated Ed25519 OpenSSH CA keypair.
#[derive(Debug)]
pub struct GeneratedSshCa {
    pub private_key_openssh: secrecy::SecretString,
    pub public_key_openssh: String,
}

/// A signed OpenSSH certificate.
#[derive(Debug, Clone)]
pub struct IssuedSshCertificate {
    /// OpenSSH certificate line (`ssh-ed25519-cert-v01@openssh.com AAAA...`).
    pub certificate: String,
    /// Serial number, lowercase hex.
    pub serial: String,
    /// End of validity (second precision).
    pub not_after: SystemTime,
    /// Valid principals embedded in the certificate.
    pub principals: Vec<String>,
}

/// OpenSSH Certificate Authority signing user, upstream, and host keys.
pub struct SshCertificateAuthority {
    signing_key: PrivateKey,
    public_key_openssh: String,
}

impl std::fmt::Debug for SshCertificateAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshCertificateAuthority")
            .field("algorithm", &self.signing_key.algorithm())
            .finish_non_exhaustive()
    }
}

impl SshCertificateAuthority {
    /// Generates a new Ed25519 OpenSSH CA keypair.
    pub fn generate(comment: &str) -> Result<GeneratedSshCa, CaError> {
        let mut seed = zeroize::Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|e| CaError::Signing(format!("random source: {e}")))?;
        let keypair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
        let private_key = PrivateKey::new(keypair.into(), comment)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        let mut private_key_openssh = private_key
            .to_openssh(LineEnding::LF)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        let public_key_openssh = private_key
            .public_key()
            .to_openssh()
            .map_err(|e| CaError::Signing(e.to_string()))?;
        Ok(GeneratedSshCa {
            private_key_openssh: std::mem::take(&mut *private_key_openssh).into(),
            public_key_openssh,
        })
    }

    /// Loads an OpenSSH CA private key (Ed25519 or ECDSA P-256/P-384).
    pub fn from_openssh(private_key_str: &str) -> Result<Self, CaError> {
        let signing_key = PrivateKey::from_openssh(private_key_str)
            .map_err(|e| CaError::InvalidCa(format!("ssh CA private key: {e}")))?;
        if signing_key.is_encrypted() {
            return Err(CaError::InvalidCa(
                "ssh CA private key must not be passphrase-encrypted".into(),
            ));
        }
        let public_key_openssh = signing_key
            .public_key()
            .to_openssh()
            .map_err(|e| CaError::InvalidCa(e.to_string()))?;
        Ok(Self {
            signing_key,
            public_key_openssh,
        })
    }

    /// The CA's OpenSSH public key line (`ssh-ed25519 AAAA...`).
    pub fn public_key_openssh(&self) -> &str {
        &self.public_key_openssh
    }

    /// The CA's [`PublicKey`].
    pub fn public_key(&self) -> &PublicKey {
        self.signing_key.public_key()
    }

    /// Signs a user's OpenSSH public key into a short-lived user certificate
    /// carrying `identity` in [`SSH_IDENTITY_EXTENSION`].
    pub fn sign_user_key(
        &self,
        public_key_openssh: &str,
        identity: &Identity,
        ttl: Duration,
    ) -> Result<IssuedSshCertificate, CaError> {
        self.sign_user_key_at(public_key_openssh, identity, ttl, SystemTime::now())
    }

    /// [`sign_user_key`](Self::sign_user_key) with an explicit issuance time.
    pub fn sign_user_key_at(
        &self,
        public_key_openssh: &str,
        identity: &Identity,
        ttl: Duration,
        now: SystemTime,
    ) -> Result<IssuedSshCertificate, CaError> {
        if ttl.is_zero() {
            return Err(CaError::InvalidRequest("zero certificate lifetime".into()));
        }
        let pubkey = parse_supported_user_key(public_key_openssh)?;
        let identity_json = extension::encode(identity)?;

        let (valid_after, valid_before, not_after) = validity_window(now, ttl)?;
        let serial = random_u64()?;
        let principals = vec![identity.sub.to_string()];

        let mut builder = Builder::new(random_nonce()?, pubkey, valid_after, valid_before)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .serial(serial)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .key_id(format!("{}:{}", identity.sub, identity.username))
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .cert_type(CertType::User)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        for principal in &principals {
            builder
                .valid_principal(principal)
                .map_err(|e| CaError::Signing(e.to_string()))?;
        }
        builder
            .extension("permit-pty", "")
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .extension("permit-port-forwarding", "")
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .extension(SSH_IDENTITY_EXTENSION, identity_json)
            .map_err(|e| CaError::Signing(e.to_string()))?;

        let cert = builder
            .sign(&self.signing_key)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        let certificate = cert
            .to_openssh()
            .map_err(|e| CaError::Signing(e.to_string()))?;
        Ok(IssuedSshCertificate {
            certificate,
            serial: format!("{serial:016x}"),
            not_after,
            principals,
        })
    }

    /// Signs an ephemeral OpenSSH user certificate for `pyled` to present to
    /// an upstream target host (`TrustedUserCAKeys`).
    pub fn sign_upstream_key(
        &self,
        public_key: &PublicKey,
        os_user: &str,
        key_id: &str,
        allow_port_forwarding: bool,
        ttl: Duration,
    ) -> Result<ssh_key::Certificate, CaError> {
        if ttl.is_zero() {
            return Err(CaError::InvalidRequest("zero certificate lifetime".into()));
        }
        let (valid_after, valid_before, _) = validity_window(SystemTime::now(), ttl)?;
        let serial = random_u64()?;
        let mut builder = Builder::new(
            random_nonce()?,
            public_key.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .serial(serial)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .key_id(key_id)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .cert_type(CertType::User)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .valid_principal(os_user)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .extension("permit-pty", "")
            .map_err(|e| CaError::Signing(e.to_string()))?;
        if allow_port_forwarding {
            builder
                .extension("permit-port-forwarding", "")
                .map_err(|e| CaError::Signing(e.to_string()))?;
        }
        builder
            .sign(&self.signing_key)
            .map_err(|e| CaError::Signing(e.to_string()))
    }

    /// Signs a host public key into an OpenSSH Host Certificate.
    pub fn sign_host_key(
        &self,
        public_key_openssh: &str,
        principals: &[String],
        key_id: &str,
        ttl: Duration,
    ) -> Result<IssuedSshCertificate, CaError> {
        if ttl.is_zero() || principals.is_empty() {
            return Err(CaError::InvalidRequest(
                "host certificate requires non-zero lifetime and at least one principal".into(),
            ));
        }
        let pubkey = PublicKey::from_openssh(public_key_openssh)
            .map_err(|e| CaError::InvalidRequest(format!("invalid host public key: {e}")))?;
        let (valid_after, valid_before, not_after) = validity_window(SystemTime::now(), ttl)?;
        let serial = random_u64()?;
        let mut builder = Builder::new(
            random_nonce()?,
            pubkey.key_data().clone(),
            valid_after,
            valid_before,
        )
        .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .serial(serial)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .key_id(key_id)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        builder
            .cert_type(CertType::Host)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        for principal in principals {
            builder
                .valid_principal(principal)
                .map_err(|e| CaError::Signing(e.to_string()))?;
        }
        let cert = builder
            .sign(&self.signing_key)
            .map_err(|e| CaError::Signing(e.to_string()))?;
        let certificate = cert
            .to_openssh()
            .map_err(|e| CaError::Signing(e.to_string()))?;
        Ok(IssuedSshCertificate {
            certificate,
            serial: format!("{serial:016x}"),
            not_after,
            principals: principals.to_vec(),
        })
    }
}

fn parse_supported_user_key(raw: &str) -> Result<ssh_key::public::KeyData, CaError> {
    let pubkey = PublicKey::from_openssh(raw.trim())
        .map_err(|e| CaError::InvalidCsr(format!("invalid OpenSSH public key: {e}")))?;
    match pubkey.algorithm() {
        Algorithm::Ed25519
        | Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256 | ssh_key::EcdsaCurve::NistP384,
        } => Ok(pubkey.key_data().clone()),
        other => Err(CaError::InvalidCsr(format!(
            "unsupported SSH key algorithm {other} (expected ssh-ed25519, ecdsa-sha2-nistp256, or ecdsa-sha2-nistp384)"
        ))),
    }
}

fn validity_window(now: SystemTime, ttl: Duration) -> Result<(u64, u64, SystemTime), CaError> {
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CaError::Signing("system clock before Unix epoch".into()))?
        .as_secs();
    let valid_after = now_secs.saturating_sub(CLOCK_SKEW.as_secs());
    let valid_before = now_secs.saturating_add(ttl.as_secs());
    let not_after = UNIX_EPOCH + Duration::from_secs(valid_before);
    Ok((valid_after, valid_before, not_after))
}

fn random_u64() -> Result<u64, CaError> {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).map_err(|e| CaError::Signing(format!("random source: {e}")))?;
    Ok(u64::from_be_bytes(bytes))
}

fn random_nonce() -> Result<[u8; 32], CaError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| CaError::Signing(format!("random source: {e}")))?;
    Ok(bytes)
}
