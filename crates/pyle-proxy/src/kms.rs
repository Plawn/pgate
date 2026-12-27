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
                namespace.as_deref(),
                token.as_ref().map(ExposeSecret::expose_secret),
                token_file.as_deref(),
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

/// Extracts the raw BIT STRING public key bytes from a DER-encoded SubjectPublicKeyInfo.
#[cfg(any(feature = "kms-vault", feature = "kms-aws"))]
fn spki_der_to_raw_key(spki_der: &[u8]) -> Result<Vec<u8>, String> {
    // Parse the BIT STRING inside SubjectPublicKeyInfo by comparing against
    // the expected DER structure: SEQUENCE { AlgorithmIdentifier, BIT STRING (0x00 || raw) }.
    // A valid SPKI for P-256 (91 bytes), P-384 (120 bytes), or Ed25519 (44 bytes) ends with
    // `0x03 <len> 0x00 <raw_key>`.
    if spki_der.len() == 91 && spki_der[24] == 0x03 && spki_der[25] == 66 && spki_der[26] == 0x00 {
        return Ok(spki_der[27..].to_vec());
    }
    if spki_der.len() == 120 && spki_der[21] == 0x03 && spki_der[22] == 98 && spki_der[23] == 0x00 {
        return Ok(spki_der[24..].to_vec());
    }
    if spki_der.len() == 44 && spki_der[10] == 0x03 && spki_der[11] == 33 && spki_der[12] == 0x00 {
        return Ok(spki_der[13..].to_vec());
    }
    Err(format!(
        "unsupported remote SPKI DER length {} (expected ECDSA P-256, P-384, or Ed25519)",
        spki_der.len()
    ))
}

#[cfg(feature = "kms-vault")]
mod vault {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use pyle_ca::{CaSigner, ca_public_key_info};
    use serde_json::json;
    use std::time::Duration;

    pub struct VaultTransitSigner {
        alg: &'static rcgen::SignatureAlgorithm,
        public_key: Vec<u8>,
        sign_url: secrecy::SecretString,
        key_version: Option<u32>,
        namespace: Option<String>,
        token: Option<secrecy::SecretString>,
        token_file: Option<String>,
        hash_alg: &'static str,
        http: reqwest::Client,
        handle: tokio::runtime::Handle,
    }

    impl VaultTransitSigner {
        #[allow(clippy::too_many_arguments)]
        pub async fn new(
            cert_pem: &str,
            addr: &str,
            mount: &str,
            key_name: &str,
            key_version: Option<u32>,
            namespace: Option<&str>,
            token: Option<&str>,
            token_file: Option<&str>,
            timeout_secs: u64,
        ) -> Result<Self, String> {
            crate::config::validate_https_url("pyle.ca.signer.addr", addr)?;
            let (alg, _) =
                ca_public_key_info(cert_pem).map_err(|e| format!("Vault CA cert: {e}"))?;
            let hash_alg = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
                "sha2-256"
            } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
                "sha2-384"
            } else if alg == &rcgen::PKCS_ED25519 {
                "none"
            } else {
                return Err("Vault Transit signer supports ECDSA P-256, P-384, or Ed25519".into());
            };
            if token.is_none() && token_file.is_none() {
                return Err("Vault signer requires `token` or `token_file`".into());
            }
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(timeout_secs.max(1)))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("Vault HTTP client: {e}"))?;

            let base = addr.trim_end_matches('/');
            let mount_clean = mount.trim_matches('/');
            let key_clean = key_name.trim_matches('/');
            let keys_url = format!("{base}/v1/{mount_clean}/keys/{key_clean}");
            let sign_url = format!("{base}/v1/{mount_clean}/sign/{key_clean}");

            // Fetch real public key from Vault at boot so `from_signer` verifies
            // that Vault actually holds the CA certificate's private key.
            let boot_token = read_token(token, token_file)?;
            let mut req = http
                .get(&keys_url)
                .header("X-Vault-Token", boot_token.expose_secret());
            if let Some(ns) = namespace {
                req = req.header("X-Vault-Namespace", ns);
            }
            let resp = req
                .send()
                .await
                .map_err(|e| format!("Vault key metadata fetch failed: {}", e.without_url()))?;
            if !resp.status().is_success() {
                return Err(format!(
                    "Vault key metadata HTTP {}",
                    resp.status().as_u16()
                ));
            }
            let meta: serde_json::Value = resp
                .json()
                .await
                .map_err(|e| format!("Vault key metadata JSON: {}", e.without_url()))?;
            let version_key = match key_version {
                Some(v) => v.to_string(),
                None => meta
                    .pointer("/data/latest_version")
                    .and_then(serde_json::Value::as_u64)
                    .ok_or("Vault key metadata missing data.latest_version")?
                    .to_string(),
            };
            let pub_str = meta
                .pointer(&format!("/data/keys/{version_key}/public_key"))
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| format!("Vault key version {version_key} missing public_key"))?;
            let public_key = parse_vault_public_key(pub_str)?;

            Ok(Self {
                alg,
                public_key,
                sign_url: sign_url.into(),
                key_version,
                namespace: namespace.map(str::to_owned),
                token: token.map(Into::into),
                token_file: token_file.map(str::to_owned),
                hash_alg,
                http,
                handle: tokio::runtime::Handle::current(),
            })
        }
    }

    fn read_token(
        token: Option<&str>,
        token_file: Option<&str>,
    ) -> Result<secrecy::SecretString, String> {
        if let Some(path) = token_file {
            let raw =
                std::fs::read_to_string(path).map_err(|e| format!("Vault token_file: {e}"))?;
            let raw = secrecy::SecretString::from(raw);
            let trimmed = raw.expose_secret().trim();
            if trimmed.is_empty() {
                return Err("Vault token_file is empty".into());
            }
            return Ok(trimmed.into());
        }
        token
            .map(Into::into)
            .ok_or_else(|| "missing Vault token".into())
    }

    fn parse_vault_public_key(raw: &str) -> Result<Vec<u8>, String> {
        if raw.contains("BEGIN PUBLIC KEY") {
            let b64: String = raw.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD
                .decode(b64.trim())
                .map_err(|_| "invalid PEM base64 in Vault public_key")?;
            spki_der_to_raw_key(&der)
        } else {
            // Ed25519 keys in Vault Transit are returned as raw base64 (32 bytes).
            STANDARD
                .decode(raw.trim())
                .map_err(|_| "invalid base64 in Vault public_key".into())
        }
    }

    impl CaSigner for VaultTransitSigner {
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            self.alg
        }

        fn public_key_raw(&self) -> &[u8] {
            &self.public_key
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError> {
            let token = read_token(
                self.token.as_ref().map(ExposeSecret::expose_secret),
                self.token_file.as_deref(),
            )
            .map_err(CaError::Signing)?;
            let mut body = json!({
                "input": STANDARD.encode(message),
                "marshaling_algorithm": "asn1",
            });
            if self.hash_alg != "none" {
                body["hash_algorithm"] = json!(self.hash_alg);
            }
            if let Some(v) = self.key_version {
                body["key_version"] = json!(v);
            }
            let http = self.http.clone();
            let url = self.sign_url.clone();
            let ns = self.namespace.clone();
            let handle = self.handle.clone();
            let result = tokio::task::block_in_place(|| {
                handle.block_on(async move {
                    let mut req = http
                        .post(url.expose_secret())
                        .header("X-Vault-Token", token.expose_secret())
                        .json(&body);
                    if let Some(ns) = ns {
                        req = req.header("X-Vault-Namespace", ns);
                    }
                    let resp = req.send().await.map_err(|e| {
                        CaError::Signing(format!("Vault sign: {}", e.without_url()))
                    })?;
                    if !resp.status().is_success() {
                        return Err(CaError::Signing(format!(
                            "Vault sign HTTP {}",
                            resp.status().as_u16()
                        )));
                    }
                    let payload: serde_json::Value = resp.json().await.map_err(|e| {
                        CaError::Signing(format!("Vault JSON: {}", e.without_url()))
                    })?;
                    let sig_str = payload
                        .pointer("/data/signature")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            CaError::Signing("Vault response missing data.signature".into())
                        })?;
                    let b64 = sig_str
                        .rsplit(':')
                        .next()
                        .ok_or_else(|| CaError::Signing("malformed Vault signature".into()))?;
                    STANDARD
                        .decode(b64)
                        .map_err(|_| CaError::Signing("invalid base64 in Vault signature".into()))
                })
            });
            if let Err(ref err) = result {
                tracing::error!(error = %err, "Vault Transit CA signing failed");
            }
            result
        }
    }
}

#[cfg(feature = "kms-aws")]
mod aws_kms {
    use super::*;
    use crate::aws::AwsIdentity;
    use aws_credential_types::provider::ProvideCredentials;
    use aws_sigv4::http_request::{
        SignableBody, SignableRequest, SigningParams, SigningSettings, sign,
    };
    use aws_sigv4::sign::v4;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use pyle_ca::{CaSigner, ca_public_key_info};
    use serde_json::json;
    use sha2::{Digest, Sha256, Sha384};
    use std::time::{Duration, SystemTime};

    pub struct AwsKmsSigner {
        alg: &'static rcgen::SignatureAlgorithm,
        kms_alg: &'static str,
        is_p384: bool,
        public_key: Vec<u8>,
        key_id: String,
        region: String,
        endpoint: secrecy::SecretString,
        identity: AwsIdentity,
        http: reqwest::Client,
        handle: tokio::runtime::Handle,
    }

    impl AwsKmsSigner {
        pub async fn new(
            cert_pem: &str,
            key_id: &str,
            region: Option<&str>,
            endpoint_url: Option<&str>,
            timeout_secs: u64,
        ) -> Result<Self, String> {
            if let Some(ep) = endpoint_url {
                crate::config::validate_https_url("pyle.ca.signer.endpoint_url", ep)?;
            }
            let (alg, _) =
                ca_public_key_info(cert_pem).map_err(|e| format!("AWS KMS CA cert: {e}"))?;
            let (kms_alg, is_p384) = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
                ("ECDSA_SHA_256", false)
            } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
                ("ECDSA_SHA_384", true)
            } else {
                return Err("AWS KMS signer supports ECDSA P-256 or P-384 CA keys".into());
            };
            let identity = AwsIdentity::from_environment().await?;
            let region = region
                .map(str::to_owned)
                .or_else(|| identity.region.clone())
                .ok_or("AWS KMS signer requires `region` or AWS_REGION")?;
            let endpoint = endpoint_url
                .map(|u| u.trim_end_matches('/').to_owned())
                .unwrap_or_else(|| format!("https://kms.{region}.amazonaws.com"));
            let http = reqwest::Client::builder()
                .timeout(Duration::from_secs(timeout_secs.max(1)))
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| format!("AWS KMS HTTP client: {e}"))?;

            // Fetch the real KMS public key at boot so `from_signer` proves key match.
            let body = serde_json::to_vec(&json!({ "KeyId": key_id }))
                .map_err(|e| format!("AWS KMS GetPublicKey body: {e}"))?;
            let payload = kms_call(
                &http,
                &identity,
                &region,
                &endpoint,
                "TrentService.GetPublicKey",
                body,
            )
            .await?;
            let spki_b64 = payload
                .get("PublicKey")
                .and_then(serde_json::Value::as_str)
                .ok_or("AWS KMS GetPublicKey response missing PublicKey")?;
            let spki_der = STANDARD
                .decode(spki_b64)
                .map_err(|_| "invalid base64 in AWS KMS PublicKey")?;
            let public_key = spki_der_to_raw_key(&spki_der)?;

            Ok(Self {
                alg,
                kms_alg,
                is_p384,
                public_key,
                key_id: key_id.to_owned(),
                region,
                endpoint: endpoint.into(),
                identity,
                http,
                handle: tokio::runtime::Handle::current(),
            })
        }
    }

    async fn kms_call(
        http: &reqwest::Client,
        identity: &AwsIdentity,
        region: &str,
        endpoint: &str,
        target: &str,
        body: Vec<u8>,
    ) -> Result<serde_json::Value, String> {
        let creds = identity
            .credentials
            .provide_credentials()
            .await
            .map_err(|e| format!("AWS credentials: {e}"))?;
        let aws_identity = creds.into();
        let signing_params = v4::SigningParams::builder()
            .identity(&aws_identity)
            .region(region)
            .name("kms")
            .time(SystemTime::now())
            .settings(SigningSettings::default())
            .build()
            .map_err(|e| format!("SigV4 params: {e}"))?;

        let url = format!("{endpoint}/");
        let headers = [
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", target),
        ];
        let signable = SignableRequest::new(
            "POST",
            &url,
            headers.into_iter(),
            SignableBody::Bytes(&body),
        )
        .map_err(|e| format!("SigV4 request: {e}"))?;

        let (instructions, _) = sign(signable, &SigningParams::V4(signing_params))
            .map_err(|e| format!("SigV4 sign: {e}"))?
            .into_parts();

        let mut req = http
            .post(&url)
            .header("content-type", "application/x-amz-json-1.1")
            .header("x-amz-target", target)
            .body(body);
        for (name, value) in instructions.headers() {
            req = req.header(name, value);
        }

        let resp = req
            .send()
            .await
            .map_err(|e| format!("AWS KMS {target}: {}", e.without_url()))?;
        if !resp.status().is_success() {
            return Err(format!("AWS KMS {target} HTTP {}", resp.status().as_u16()));
        }
        resp.json()
            .await
            .map_err(|e| format!("AWS KMS {target} JSON: {}", e.without_url()))
    }

    impl CaSigner for AwsKmsSigner {
        fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
            self.alg
        }

        fn public_key_raw(&self) -> &[u8] {
            &self.public_key
        }

        fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CaError> {
            // Hash locally and use MessageType=DIGEST so certificates > 4096 bytes succeed.
            let digest: Vec<u8> = if self.is_p384 {
                Sha384::digest(message).to_vec()
            } else {
                Sha256::digest(message).to_vec()
            };
            let body = serde_json::to_vec(&json!({
                "KeyId": self.key_id,
                "Message": STANDARD.encode(&digest),
                "MessageType": "DIGEST",
                "SigningAlgorithm": self.kms_alg,
            }))
            .map_err(|e| CaError::Signing(e.to_string()))?;

            let identity = self.identity.clone();
            let region = self.region.clone();
            let endpoint = self.endpoint.clone();
            let http = self.http.clone();
            let handle = self.handle.clone();

            let result = tokio::task::block_in_place(|| {
                handle.block_on(async move {
                    let payload = kms_call(
                        &http,
                        &identity,
                        &region,
                        endpoint.expose_secret(),
                        "TrentService.Sign",
                        body,
                    )
                    .await
                    .map_err(CaError::Signing)?;
                    let b64 = payload
                        .get("Signature")
                        .and_then(serde_json::Value::as_str)
                        .ok_or_else(|| {
                            CaError::Signing("AWS KMS response missing Signature".into())
                        })?;
                    STANDARD
                        .decode(b64)
                        .map_err(|_| CaError::Signing("invalid base64 in AWS KMS signature".into()))
                })
            });
            if let Err(ref err) = result {
                tracing::error!(error = %err, "AWS KMS CA signing failed");
            }
            result
        }
    }
}
