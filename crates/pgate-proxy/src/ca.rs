//! The user CA as an application bean: the signing CA, the CAs still trusted,
//! and the lifetime of what it issues. Loaded once from `pgate.ca`.

use std::sync::Arc;
use std::time::Duration;

use pgate_ca::{CertificateAuthority, TrustStore};
use r2e::prelude::*;

use crate::config::PgateSettings;

#[derive(Clone)]
pub struct UserCa {
    inner: Arc<Inner>,
}

struct Inner {
    authority: CertificateAuthority,
    trust: TrustStore,
    chain_pem: String,
    cert_ttl: Duration,
}

impl UserCa {
    /// `trusted_pems`: further CA certificates still accepted (CA rotation).
    pub fn new(
        authority: CertificateAuthority,
        trusted_pems: &[String],
        cert_ttl: Duration,
    ) -> Result<Self, pgate_ca::CaError> {
        let mut pems = vec![authority.cert_pem().to_owned()];
        pems.extend(trusted_pems.iter().cloned());
        let trust = TrustStore::from_pems(pems.iter().map(String::as_str))?;
        let chain_pem = pems
            .iter()
            .map(|pem| format!("{}\n", pem.trim_end()))
            .collect();
        Ok(Self {
            inner: Arc::new(Inner {
                authority,
                trust,
                chain_pem,
                cert_ttl,
            }),
        })
    }

    pub fn authority(&self) -> &CertificateAuthority {
        &self.inner.authority
    }

    /// Verifies user certificates: signing CA plus the CAs being rotated out.
    pub fn trust(&self) -> &TrustStore {
        &self.inner.trust
    }

    /// PEM bundle of every CA whose user certificates are accepted.
    pub fn chain_pem(&self) -> &str {
        &self.inner.chain_pem
    }

    /// Default and maximum lifetime of an issued certificate.
    pub fn cert_ttl(&self) -> Duration {
        self.inner.cert_ttl
    }
}

fn read(path: &str, what: &str) -> Result<String, BootError> {
    std::fs::read_to_string(path).map_err(|e| format!("{what} {path}: {e}").into())
}

#[producer]
pub async fn load_user_ca(settings: PgateSettings) -> Result<UserCa, BootError> {
    let ca = &settings.ca;
    let (Some(cert), Some(key)) = (&ca.cert, &ca.key) else {
        return Err(
            "pgate.ca.cert and pgate.ca.key are not set; create the user CA with \
             `pgated ca init --cert <file> --key <file>`"
                .into(),
        );
    };
    if ca.cert_ttl_secs == 0 {
        return Err("pgate.ca.cert_ttl_secs must be greater than 0".into());
    }
    let authority = CertificateAuthority::from_pem(
        &read(cert, "CA certificate")?,
        &read(key, "CA private key")?,
    )
    .map_err(|e| format!("user CA ({cert}): {e}"))?;
    let trusted = ca
        .trusted
        .iter()
        .map(|path| read(path, "trusted CA certificate"))
        .collect::<Result<Vec<_>, _>>()?;
    let user_ca = UserCa::new(authority, &trusted, Duration::from_secs(ca.cert_ttl_secs))
        .map_err(|e| format!("user CA trust store: {e}"))?;
    Ok(user_ca)
}
