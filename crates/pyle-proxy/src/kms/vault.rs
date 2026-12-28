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
        let (alg, _) = ca_public_key_info(cert_pem).map_err(|e| format!("Vault CA cert: {e}"))?;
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
        let raw = std::fs::read_to_string(path).map_err(|e| format!("Vault token_file: {e}"))?;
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
        let result =
            tokio::task::block_in_place(|| {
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
