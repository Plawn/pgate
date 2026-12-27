//! The user CA as an application bean: the signing CA, the CAs still trusted,
//! and the lifetime of what it issues. Loaded once from `pyle.ca`.

use std::sync::Arc;
use std::time::Duration;

use pyle_ca::{CertificateAuthority, TrustStore};
use r2e::prelude::*;

use crate::config::PyleSettings;
use crate::pem_source;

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
    ) -> Result<Self, pyle_ca::CaError> {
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

#[producer]
pub async fn load_user_ca(settings: PyleSettings) -> Result<UserCa, BootError> {
    let ca = &settings.ca;
    let Some(cert) = &ca.cert else {
        return Err("pyle.ca.cert is not set; create the user CA with \
             `pyled ca init --cert <file> --key <file>`"
            .into());
    };
    let cert_pem = pem_source::read(cert, "CA certificate")?;
    let authority = match (&ca.key, &ca.signer) {
        (Some(_), Some(_)) => {
            return Err("set either pyle.ca.key or pyle.ca.signer, not both".into());
        }
        (None, Some(signer_cfg)) => crate::kms::build_authority(&cert_pem, signer_cfg)
            .await
            .map_err(|e| format!("user CA ({}): {e}", pem_source::describe(cert)))?,
        (Some(key), None) => CertificateAuthority::from_pem(
            &cert_pem,
            &pem_source::read(secrecy::ExposeSecret::expose_secret(key), "CA private key")?,
        )
        .map_err(|e| format!("user CA ({}): {e}", pem_source::describe(cert)))?,
        (None, None) => {
            return Err(
                "pyle.ca.key (or pyle.ca.signer) is not set; create the user CA with \
                 `pyled ca init --cert <file> --key <file>`"
                    .into(),
            );
        }
    };
    let trusted = ca
        .trusted
        .iter()
        .map(|source| pem_source::read(source, "trusted CA certificate"))
        .collect::<Result<Vec<_>, _>>()?;
    let user_ca = UserCa::new(
        authority,
        &trusted,
        Duration::from_secs(ca.cert_ttl_secs.get()),
    )
    .map_err(|e| format!("user CA trust store: {e}"))?;
    Ok(user_ca)
}
