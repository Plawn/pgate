//! Remote KMS signing backends for [`pyle_ca::CertificateAuthority`].
//!
//! Configured under `pyle.ca.signer` (and `pyle.database_ca.signer`):
//! - `type: vault` (`kms-vault` feature): HashiCorp Vault Transit Engine (`/v1/<mount>/sign/<key>`)
//! - `type: aws_kms` (`kms-aws` feature): AWS KMS `Sign` API (`MessageType: DIGEST`) with SigV4
//!
//! Security guarantees:
//! - Both backends enforce `https://` URLs (loopback `http://` allowed for local dev only).
//! - At boot, both backends fetch the **real public key** from Vault / AWS KMS and
//!   compare it against the configured CA certificate (`CertificateAuthority::from_signer`).
//! - AWS KMS uses `MessageType: DIGEST` (SHA-256 / SHA-384) so certificates larger than
//!   AWS's 4 096-byte `RAW` limit are always supported.

#[cfg(any(feature = "kms-vault", feature = "kms-aws"))]
use pyle_ca::CaError;
use pyle_ca::CertificateAuthority;
#[cfg(any(feature = "kms-vault", feature = "kms-aws"))]
use secrecy::ExposeSecret;
use serde::Deserialize;

/// Pluggable CA signing backend configuration.
#[derive(Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum CaSignerConfig {
    /// HashiCorp Vault Transit Engine (`POST /v1/<mount>/sign/<key_name>`).
    Vault {
        /// Vault server base URL, e.g. `https://vault.internal:8200`.
        addr: secrecy::SecretString,
        /// Transit key name (ECDSA P-256, ECDSA P-384, or Ed25519).
        key_name: String,
        /// Transit mount path (default: `"transit"`).
        #[serde(default = "default_vault_mount")]
        mount: String,
        /// Optional pinned key version (recommended to prevent silent rotation mismatch).
        #[serde(default)]
        key_version: Option<u32>,
        /// Optional Vault Enterprise namespace (`X-Vault-Namespace`).
        #[serde(default)]
        namespace: Option<String>,
        /// Vault token (prefer `token_file` or `${VAULT_TOKEN}`).
        #[serde(default)]
        token: Option<secrecy::SecretString>,
        /// Path to a file holding the Vault token (e.g. Kubernetes Vault Agent sink).
        #[serde(default)]
        token_file: Option<String>,
        /// Optional HTTP timeout in seconds (default: 10).
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
    /// AWS KMS asymmetric signing key (`Sign` API, ECDSA_SHA_256 / ECDSA_SHA_384).
    AwsKms {
        /// KMS key ID, key ARN, alias name, or alias ARN.
        key_id: String,
        /// AWS region (falls back to the standard AWS environment chain).
        #[serde(default)]
        region: Option<String>,
        /// Optional custom endpoint URL (e.g. LocalStack or VPC endpoint).
        #[serde(default)]
        endpoint_url: Option<secrecy::SecretString>,
        /// Optional HTTP timeout in seconds (default: 10).
        #[serde(default = "default_timeout_secs")]
        timeout_secs: u64,
    },
}

fn default_vault_mount() -> String {
    "transit".into()
}

fn default_timeout_secs() -> u64 {
    10
}

impl std::fmt::Debug for CaSignerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Vault {
                addr,
                key_name,
                mount,
                key_version,
                ..
            } => f
                .debug_struct("Vault")
                .field("addr", addr)
                .field("mount", mount)
                .field("key_name", key_name)
                .field("key_version", key_version)
                .finish_non_exhaustive(),
            Self::AwsKms { key_id, region, .. } => f
                .debug_struct("AwsKms")
                .field("key_id", key_id)
                .field("region", region)
                .finish_non_exhaustive(),
        }
    }
}

/// Builds a [`CertificateAuthority`] backed by a configured remote KMS signer,
/// verifying at boot that the remote key's public key matches `cert_pem`.
pub async fn build_authority(
    cert_pem: &str,
    config: &CaSignerConfig,
) -> Result<CertificateAuthority, String> {
    let _ = cert_pem;
    match config {
        #[cfg(feature = "kms-vault")]
        CaSignerConfig::Vault {
            addr,
            key_name,
            mount,
            key_version,
            namespace,
            token,
            token_file,
            timeout_secs,
        } => {
            let signer = vault::VaultTransitSigner::new(
                cert_pem,
                addr.expose_secret(),
                mount,
                key_name,
                *key_version,
                vault::VaultAuth {
                    namespace: namespace.clone(),
                    token: token.clone(),
                    token_file: token_file.clone(),
                },
                *timeout_secs,
            )
            .await?;
            CertificateAuthority::from_signer(cert_pem, signer)
                .map_err(|e| format!("Vault CA signer: {e}"))
        }
        #[cfg(not(feature = "kms-vault"))]
        CaSignerConfig::Vault { .. } => {
            Err("pyled was built without the `kms-vault` feature".into())
        }

        #[cfg(feature = "kms-aws")]
        CaSignerConfig::AwsKms {
            key_id,
            region,
            endpoint_url,
            timeout_secs,
        } => {
            let signer = aws_kms::AwsKmsSigner::new(
                cert_pem,
                key_id,
                region.as_deref(),
                endpoint_url.as_ref().map(ExposeSecret::expose_secret),
                *timeout_secs,
            )
            .await?;
            CertificateAuthority::from_signer(cert_pem, signer)
                .map_err(|e| format!("AWS KMS CA signer: {e}"))
        }
        #[cfg(not(feature = "kms-aws"))]
        CaSignerConfig::AwsKms { .. } => {
            Err("pyled was built without the `kms-aws` feature".into())
        }
    }
}

/// Bridge the synchronous CaSigner callback to the provider's async HTTP client.
/// The future completes here and can borrow the signer and its credentials.
#[cfg(any(feature = "kms-vault", feature = "kms-aws"))]
fn sign_remote(
    handle: &tokio::runtime::Handle,
    provider: &str,
    request: impl Future<Output = Result<Vec<u8>, CaError>>,
) -> Result<Vec<u8>, CaError> {
    let result = tokio::task::block_in_place(|| handle.block_on(request));
    if let Err(ref err) = result {
        tracing::error!(error = %err, "{provider} CA signing failed");
    }
    result
}

/// Extracts the raw BIT STRING public key bytes from a DER-encoded SubjectPublicKeyInfo.
#[cfg(any(feature = "kms-vault", feature = "kms-aws"))]
fn spki_der_to_raw_key(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    use rcgen::{PublicKeyData, SubjectPublicKeyInfo};
    let key = SubjectPublicKeyInfo::from_der(spki_der)
        .map_err(|e| format!("invalid remote public key: {e}"))?;
    Ok(key.der_bytes().to_vec())
}

#[cfg(feature = "kms-aws")]
mod aws_kms;
#[cfg(feature = "kms-vault")]
mod vault;

#[cfg(all(test, any(feature = "kms-vault", feature = "kms-aws")))]
mod tests {
    use super::*;
    use rcgen::{
        KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_ECDSA_P384_SHA384, PKCS_ED25519, PublicKeyData,
    };

    #[test]
    fn remote_spki_matches_raw_ca_keys() {
        for alg in [
            &PKCS_ECDSA_P256_SHA256,
            &PKCS_ECDSA_P384_SHA384,
            &PKCS_ED25519,
        ] {
            let pair = KeyPair::generate_for(alg).unwrap();
            let mut der = pair.subject_public_key_info();
            assert_eq!(spki_der_to_raw_key(&der).unwrap(), pair.public_key_raw());
            der.push(0);
            assert!(spki_der_to_raw_key(&der).is_err());
        }
    }
}
