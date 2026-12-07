//! The database CA: `pgated` signs itself a certificate for each session,
//! named after the role, and the target lets it in by `cert`. No password of
//! the database is stored anywhere.
//!
//! This CA is not the user CA. Whoever holds a certificate of the database
//! CA is a role of the database; a user certificate must never be one.

use std::sync::Arc;
use std::time::Duration;

use pgate_ca::CertificateAuthority;
use pgate_common::RoleName;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::UpstreamError;
use crate::config::PgateSettings;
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
            .map_err(|e| format!("pgate.database_ca: {e}"))?;
        Ok(Self::new(authority, ttl))
    }

    /// The CA of `pgate.database_ca`, `None` when it is not configured.
    pub fn from_settings(settings: &PgateSettings) -> Result<Option<Arc<Self>>, String> {
        let ca = &settings.database_ca;
        let (cert_source, key_source) = match (ca.cert.as_deref(), ca.key.as_deref()) {
            (None, None) => return Ok(None),
            (Some(cert), Some(key)) => (cert, key),
            _ => return Err("pgate.database_ca: cert and key go together".into()),
        };
        let cert_pem = pem_source::read(cert_source, "pgate.database_ca.cert")?;
        let key_pem = pem_source::read(key_source, "pgate.database_ca.key")?;
        let user_ca = settings
            .ca
            .cert
            .as_deref()
            .and_then(|source| pem_source::read(source, "pgate.ca.cert").ok());
        if user_ca.is_some_and(|user| user.trim() == cert_pem.trim()) {
            return Err(
                "pgate.database_ca is the user CA: it must be a CA of its own, or every user \
                 certificate would be accepted by the databases"
                    .into(),
            );
        }
        let ttl = Duration::from_secs(ca.cert_ttl_secs.get());
        Self::from_pem(&cert_pem, &key_pem, ttl).map(|ca| Some(Arc::new(ca)))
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
