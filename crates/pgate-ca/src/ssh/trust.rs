//! Verification of OpenSSH user and host certificates.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgate_common::Identity;
use ssh_key::certificate::CertType;
use ssh_key::{Certificate, PublicKey};

use super::extension::{self, SSH_IDENTITY_EXTENSION};
use crate::CaError;
use crate::authority::CLOCK_SKEW;

/// A verified OpenSSH user certificate and its extracted identity.
#[derive(Debug, Clone)]
pub struct VerifiedSshCertificate {
    pub identity: Identity,
    pub serial: String,
    pub issued_at: SystemTime,
    pub not_after: SystemTime,
}

/// Set of trusted OpenSSH CA public keys (active + rotated CAs).
#[derive(Clone, Debug)]
pub struct SshTrustStore {
    cas: Vec<PublicKey>,
}

impl SshTrustStore {
    /// Builds a trust store from one or more OpenSSH CA public keys.
    pub fn from_public_keys(keys: Vec<PublicKey>) -> Result<Self, CaError> {
        if keys.is_empty() {
            return Err(CaError::InvalidCa("no SSH CA public keys provided".into()));
        }
        Ok(Self { cas: keys })
    }

    /// Parses OpenSSH public key strings into a trust store.
    pub fn from_openssh_keys<'a>(keys: impl IntoIterator<Item = &'a str>) -> Result<Self, CaError> {
        let parsed = keys
            .into_iter()
            .map(|k| {
                PublicKey::from_openssh(k.trim())
                    .map_err(|e| CaError::InvalidCa(format!("ssh CA public key: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_public_keys(parsed)
    }

    /// Verifies an OpenSSH user certificate at the current time.
    pub fn verify_user(&self, cert: &Certificate) -> Result<VerifiedSshCertificate, CaError> {
        self.verify_user_at(cert, SystemTime::now())
    }

    /// Verifies an OpenSSH user certificate at an explicit timestamp.
    pub fn verify_user_at(
        &self,
        cert: &Certificate,
        now: SystemTime,
    ) -> Result<VerifiedSshCertificate, CaError> {
        if cert.cert_type() != CertType::User {
            return Err(CaError::InvalidCertificate(
                "expected an OpenSSH user certificate".into(),
            ));
        }
        self.verify_signature_and_time(cert, now)?;

        let principals = cert.valid_principals();
        if principals.len() != 1 {
            return Err(CaError::InvalidCertificate(
                "user certificate must carry exactly one subject principal".into(),
            ));
        }
        let sub = &principals[0];
        let ext = cert
            .extensions()
            .get(SSH_IDENTITY_EXTENSION)
            .ok_or_else(|| {
                CaError::InvalidCertificate(format!(
                    "missing required extension {SSH_IDENTITY_EXTENSION}"
                ))
            })?;
        let identity = extension::decode(sub, ext)?;
        let valid_after = cert.valid_after();
        let issued_at =
            UNIX_EPOCH + Duration::from_secs(valid_after.saturating_add(CLOCK_SKEW.as_secs()));
        let not_after = UNIX_EPOCH + Duration::from_secs(cert.valid_before());

        Ok(VerifiedSshCertificate {
            identity,
            serial: format!("{:016x}", cert.serial()),
            issued_at,
            not_after,
        })
    }

    /// Verifies an upstream OpenSSH host certificate against the trusted Host CAs
    /// and checks that at least one expected principal matches.
    pub fn verify_host(
        &self,
        cert: &Certificate,
        expected_principals: &[String],
    ) -> Result<(), CaError> {
        self.verify_host_at(cert, expected_principals, SystemTime::now())
    }

    /// [`verify_host`](Self::verify_host) at an explicit timestamp.
    pub fn verify_host_at(
        &self,
        cert: &Certificate,
        expected_principals: &[String],
        now: SystemTime,
    ) -> Result<(), CaError> {
        if cert.cert_type() != CertType::Host {
            return Err(CaError::InvalidCertificate(
                "expected an OpenSSH host certificate".into(),
            ));
        }
        self.verify_signature_and_time(cert, now)?;
        if !expected_principals.is_empty() {
            let matches = cert
                .valid_principals()
                .iter()
                .any(|p| expected_principals.iter().any(|exp| exp == p));
            if !matches {
                return Err(CaError::InvalidCertificate(
                    "host certificate principal does not match target".into(),
                ));
            }
        }
        Ok(())
    }

    fn verify_signature_and_time(
        &self,
        cert: &Certificate,
        now: SystemTime,
    ) -> Result<(), CaError> {
        let now_secs = now
            .duration_since(UNIX_EPOCH)
            .map_err(|_| CaError::InvalidCertificate("clock before epoch".into()))?
            .as_secs();
        if now_secs < cert.valid_after() || now_secs >= cert.valid_before() {
            return Err(CaError::InvalidCertificate(
                "SSH certificate is expired or not yet valid".into(),
            ));
        }
        let fingerprints: Vec<_> = self
            .cas
            .iter()
            .map(|ca| ca.fingerprint(ssh_key::HashAlg::Sha256))
            .collect();
        cert.validate(fingerprints.iter())
            .map_err(|e| CaError::InvalidCertificate(format!("SSH certificate signature: {e}")))?;
        Ok(())
    }
}
