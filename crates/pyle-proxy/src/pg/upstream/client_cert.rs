//! The database CA: `pyled` signs itself a certificate for each session,
//! named after the role, and the target lets it in by `cert`. No password of
//! the database is stored anywhere.
//!
//! This CA is not the user CA. Whoever holds a certificate of the database
//! CA is a role of the database; a user certificate must never be one.

use std::sync::Arc;
use std::time::Duration;

use pyle_ca::CertificateAuthority;
use pyle_common::RoleName;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::UpstreamError;
use crate::config::PyleSettings;
use crate::pem_source;

pub struct DatabaseCa {
    authority: CertificateAuthority,
    ttl: Duration,
}

impl DatabaseCa {
    /// `ttl`: lifetime of each certificate. It only has to outlive the
    /// handshake: an open session does not need it any more.
    pub fn new(authority: CertificateAuthority, ttl: Duration) -> Self {
        Self { authority, ttl }
    }

    pub fn from_pem(cert_pem: &str, key_pem: &str, ttl: Duration) -> Result<Self, String> {
        let authority = CertificateAuthority::from_pem(cert_pem, key_pem)
            .map_err(|e| format!("pyle.database_ca: {e}"))?;
        Ok(Self::new(authority, ttl))
    }

    /// The CA of `pyle.database_ca`, `None` when it is not configured (PEM-only sync helper).
    pub fn from_settings(settings: &PyleSettings) -> Result<Option<Arc<Self>>, String> {
        let ca = &settings.database_ca;
        let (cert_source, key_source) = match (
            ca.cert.as_deref(),
            ca.key.as_ref().map(secrecy::ExposeSecret::expose_secret),
        ) {
            (None, None) if ca.signer.is_none() => return Ok(None),
            (Some(cert), Some(key)) if ca.signer.is_none() => (cert, key),
            _ => return Err("pyle.database_ca: cert and key go together".into()),
        };
        let cert_pem = pem_source::read(cert_source, "pyle.database_ca.cert")?;
        let key_pem = pem_source::read(key_source, "pyle.database_ca.key")?;
        ensure_distinct_from_user_ca(settings, &cert_pem)?;
        let ttl = Duration::from_secs(ca.cert_ttl_secs.get());
        Self::from_pem(&cert_pem, &key_pem, ttl).map(|ca| Some(Arc::new(ca)))
    }

    /// Async loader supporting both PEM keys and remote KMS signers (`pyle.database_ca.signer`).
    pub async fn from_settings_async(settings: &PyleSettings) -> Result<Option<Arc<Self>>, String> {
        let ca = &settings.database_ca;
        if ca.signer.is_none() {
            return Self::from_settings(settings);
        }
        if ca.key.is_some() {
            return Err(
                "set either pyle.database_ca.key or pyle.database_ca.signer, not both".into(),
            );
        }
        let Some(cert_source) = ca.cert.as_deref() else {
            return Err("pyle.database_ca.cert is required when signer is configured".into());
        };
        let cert_pem = pem_source::read(cert_source, "pyle.database_ca.cert")?;
        ensure_distinct_from_user_ca(settings, &cert_pem)?;
        let signer_cfg = ca.signer.as_ref().expect("checked above");
        let authority = crate::kms::build_authority(&cert_pem, signer_cfg)
            .await
            .map_err(|e| format!("pyle.database_ca: {e}"))?;
        let ttl = Duration::from_secs(ca.cert_ttl_secs.get());
        Ok(Some(Arc::new(Self::new(authority, ttl))))
    }

    /// A certificate for `role` and its key, for one handshake.
    pub(super) fn credentials(
        &self,
        role: &RoleName,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), UpstreamError> {
        let issued = self
            .authority
            .issue_client(role, self.ttl)
            .map_err(|e| UpstreamError::Auth(format!("database CA: {e}")))?;
        Ok((vec![issued.cert_der], PrivateKeyDer::Pkcs8(issued.key_der)))
    }
}

fn ensure_distinct_from_user_ca(settings: &PyleSettings, cert_pem: &str) -> Result<(), String> {
    let db_spki =
        pyle_ca::cert_spki_der(cert_pem).map_err(|e| format!("pyle.database_ca.cert: {e}"))?;
    let user_ca_sources = settings.ca.cert.iter().chain(settings.ca.trusted.iter());
    for source in user_ca_sources {
        if let Ok(user_pem) = pem_source::read(source, "pyle.ca")
            && let Ok(user_spki) = pyle_ca::cert_spki_der(&user_pem)
            && user_spki == db_spki
        {
            return Err(
                "pyle.database_ca shares a key with a user CA (pyle.ca.cert or \
                 pyle.ca.trusted): it must be a CA of its own, or every user \
                 certificate would be accepted by the databases"
                    .into(),
            );
        }
    }
    Ok(())
}
