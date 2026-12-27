//! Generic MDM machine-certificate verification and device posture synchronization.
//!
//! Vendor-neutral by design:
//! - Machine trust is anchored in any MDM CA (ACME / SCEP) configured under
//!   `pyle.devices.mdm.ca_certs`.
//! - Posture and quarantine updates arrive either by push (`POST /api/v1/mdm/events`)
//!   or by pull through [`MdmProvider`] (with a generic configurable HTTP provider
//!   in [`HttpMdmProvider`]).

pub mod provider;
pub mod sync;

use std::sync::Arc;
use std::time::SystemTime;

use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_ca::{MdmTrustStore, SerialSource};
use pyle_common::devices::MdmProof;
use r2e::prelude::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::config::PyleSettings;
use crate::pem_source;

pub use self::provider::{DevicePosture, HttpMdmProvider, HttpMdmSettings, MdmError, MdmProvider};
pub use self::sync::MdmSyncPlugin;

/// Configuration under `pyle.devices.mdm`.
#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MdmSettings {
    /// Paths or inline PEMs of MDM Certificate Authorities trusted to issue
    /// machine certificates (ACME / SCEP).
    pub ca_certs: Vec<String>,
    /// Where to extract the hardware serial / UDID from the machine certificate.
    pub serial_source: SerialSource,
    /// Require the `id-kp-clientAuth` Extended Key Usage on the machine certificate.
    pub require_client_auth_eku: bool,
    /// Shared secret authorizing `POST /api/v1/mdm/events` (via `X-Pyle-Signature`
    /// HMAC-SHA256 or `Authorization: Bearer`).
    pub webhook_secret: Option<secrecy::SecretString>,
    /// Optional generic HTTP pull provider for periodic posture checks.
    pub provider: Option<HttpMdmSettings>,
    /// Optional maximum age (seconds) of the last positive posture check before
    /// a `managed` device is refused.
    pub max_posture_age_secs: Option<u64>,
}

// Hand-written: redact webhook_secret and inline CA PEMs.
impl std::fmt::Debug for MdmSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MdmSettings")
            .field("ca_certs_count", &self.ca_certs.len())
            .field("serial_source", &self.serial_source)
            .field("require_client_auth_eku", &self.require_client_auth_eku)
            .field("webhook_configured", &self.webhook_secret.is_some())
            .field("provider", &self.provider)
            .field("max_posture_age_secs", &self.max_posture_age_secs)
            .finish()
    }
}

impl MdmSettings {
    pub fn has_ca(&self) -> bool {
        !self.ca_certs.is_empty()
    }

    pub fn validate(&self) -> Result<(), String> {
        if let Some(secret) = &self.webhook_secret
            && secrecy::ExposeSecret::expose_secret(secret)
                .trim()
                .is_empty()
        {
            return Err("pyle.devices.mdm.webhook_secret must not be empty".into());
        }
        if let Some(provider) = &self.provider {
            provider.validate()?;
        }
        if let Some(age) = self.max_posture_age_secs
            && age == 0
        {
            return Err("pyle.devices.mdm.max_posture_age_secs must be > 0".into());
        }
        Ok(())
    }
}

/// Verified identity extracted from an [`MdmProof`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedMdmProof {
    pub serial: String,
    pub cert_fingerprint: String,
}

/// Server-side verifier for MDM machine-certificate proofs.
#[derive(Clone, Default)]
pub struct MdmVerifier {
    trust: Option<Arc<MdmTrustStore>>,
    serial_source: SerialSource,
    require_client_auth_eku: bool,
}

impl MdmVerifier {
    pub fn from_pems(
        pems: &[String],
        serial_source: SerialSource,
        require_client_auth_eku: bool,
    ) -> Result<Self, String> {
        let trust = if pems.is_empty() {
            None
        } else {
            let store = MdmTrustStore::from_pems(pems)
                .map_err(|e| format!("invalid MDM CA configuration: {e}"))?;
            Some(Arc::new(store))
        };
        Ok(Self {
            trust,
            serial_source,
            require_client_auth_eku,
        })
    }

    pub fn is_configured(&self) -> bool {
        self.trust.is_some()
    }

    /// Verifies `proof` against the configured MDM CA chain and the exact
    /// `(sub, nonce, csr)` tuple.
    pub fn verify(
        &self,
        sub: &str,
        nonce: &str,
        csr: &str,
        proof: &MdmProof,
    ) -> Result<VerifiedMdmProof, HttpError> {
        let Some(trust) = &self.trust else {
            return Err(HttpError::forbidden(
                "MDM machine certificate verification is not configured on this server",
            ));
        };
        let signature = STANDARD
            .decode(&proof.signature)
            .map_err(|_| HttpError::forbidden("invalid MDM proof signature encoding"))?;
        let message = MdmProof::message(sub, nonce, csr);
        let verified = trust
            .verify_proof(
                &proof.cert_chain_pem,
                &proof.algorithm,
                &message,
                &signature,
                SystemTime::now(),
                self.require_client_auth_eku,
                &self.serial_source,
            )
            .map_err(|e| {
                tracing::debug!(error = %e, sub, "MDM machine certificate verification failed");
                HttpError::forbidden("invalid or untrusted MDM machine certificate proof")
            })?;
        let digest = Sha256::digest(&verified.leaf_der);
        let cert_fingerprint = digest.iter().map(|b| format!("{b:02x}")).collect();
        Ok(VerifiedMdmProof {
            serial: verified.serial,
            cert_fingerprint,
        })
    }
}

#[producer]
pub async fn load_mdm_verifier(settings: PyleSettings) -> Result<MdmVerifier, BootError> {
    let mdm = &settings.devices.mdm;
    let pems = mdm
        .ca_certs
        .iter()
        .map(|src| pem_source::read(src, "MDM CA certificate"))
        .collect::<Result<Vec<_>, _>>()?;
    MdmVerifier::from_pems(
        &pems,
        mdm.serial_source.clone(),
        mdm.require_client_auth_eku,
    )
    .map_err(Into::into)
}
