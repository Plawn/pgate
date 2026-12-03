//! The database CA: `pgated` signs itself a certificate for each session,
//! named after the role, and the target lets it in by `cert`. No password of
//! the database is stored anywhere.
//!
//! This CA is not the user CA. Whoever holds a certificate of the database
//! CA is a role of the database; a user certificate must never be one.

use std::sync::Arc;
use std::time::Duration;

use pgate_ca::CertificateAuthority;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

use super::UpstreamError;
use crate::config::PgateSettings;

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
        let (cert_path, key_path) = match (ca.cert.as_deref(), ca.key.as_deref()) {
            (None | Some(""), None | Some("")) => return Ok(None),
            (Some(cert), Some(key)) if !cert.is_empty() && !key.is_empty() => (cert, key),
            _ => return Err("pgate.database_ca: cert and key go together".into()),
        };
        if ca.cert_ttl_secs == 0 {
            return Err("pgate.database_ca.cert_ttl_secs must be greater than 0".into());
        }
        let read = |what: &str, path: &str| {
            std::fs::read_to_string(path)
                .map_err(|e| format!("pgate.database_ca.{what} {path}: {e}"))
        };
        let cert_pem = read("cert", cert_path)?;
        let key_pem = read("key", key_path)?;
        let user_ca = settings
            .ca
            .cert
            .as_deref()
            .and_then(|path| std::fs::read_to_string(path).ok());
        if user_ca.is_some_and(|user| user.trim() == cert_pem.trim()) {
            return Err(
                "pgate.database_ca is the user CA: it must be a CA of its own, or every user \
                 certificate would be accepted by the databases"
                    .into(),
            );
        }
        let ttl = Duration::from_secs(ca.cert_ttl_secs);
        Self::from_pem(&cert_pem, &key_pem, ttl).map(|ca| Some(Arc::new(ca)))
    }

    /// A certificate for `role` and its key, for one handshake.
    pub(super) fn credentials(
        &self,
        role: &str,
    ) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), UpstreamError> {
        let issued = self
            .authority
            .issue_client(role, self.ttl)
            .map_err(|e| UpstreamError::Auth(format!("database CA: {e}")))?;
        Ok((vec![issued.cert_der], PrivateKeyDer::Pkcs8(issued.key_der)))
    }
}
