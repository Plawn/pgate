use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use pyle_ca::{CaSigner, ca_public_key_info};
use serde::{Deserialize, Serialize};
use std::time::Duration;

#[derive(Deserialize)]
struct VaultResponse<T> {
    data: T,
}

#[derive(Deserialize)]
struct Metadata {
    latest_version: Option<u32>,
    keys: std::collections::BTreeMap<u32, KeyVersion>,
}

#[derive(Deserialize)]
struct KeyVersion {
    public_key: Option<String>,
}

#[derive(Serialize)]
struct Sign {
    input: String,
    marshaling_algorithm: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    hash_algorithm: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_version: Option<u32>,
}

#[derive(Deserialize)]
struct Signed {
    signature: String,
}

pub struct VaultTransitSigner {
    alg: &'static rcgen::SignatureAlgorithm,
    public_key: Vec<u8>,
    sign_url: secrecy::SecretString,
    key_version: Option<u32>,
    auth: VaultAuth,
    hash_alg: Option<&'static str>,
    http: reqwest::Client,
    handle: tokio::runtime::Handle,
}

impl VaultTransitSigner {
    pub async fn new(
        cert_pem: &str,
        addr: &str,
        mount: &str,
        key_name: &str,
        key_version: Option<u32>,
        auth: VaultAuth,
        timeout_secs: u64,
    ) -> Result<Self, String> {
        crate::config::validate_https_url("pyle.ca.signer.addr", addr)?;
        let (alg, _) = ca_public_key_info(cert_pem).map_err(|e| format!("Vault CA cert: {e}"))?;
        let hash_alg = if alg == &rcgen::PKCS_ECDSA_P256_SHA256 {
            Some("sha2-256")
        } else if alg == &rcgen::PKCS_ECDSA_P384_SHA384 {
            Some("sha2-384")
        } else if alg == &rcgen::PKCS_ED25519 {
            None
        } else {
            return Err("Vault Transit signer supports ECDSA P-256, P-384, or Ed25519".into());
        };
        if auth.token.is_none() && auth.token_file.is_none() {
            return Err("Vault signer requires `token` or `token_file`".into());
        }
        let http = crate::outbound::client(Duration::from_secs(timeout_secs.max(1)))
            .map_err(|e| format!("Vault HTTP client: {e}"))?;

        let base = addr.trim_end_matches('/');
        let mount_clean = mount.trim_matches('/');
        let key_clean = key_name.trim_matches('/');
        let keys_url = format!("{base}/v1/{mount_clean}/keys/{key_clean}");
        let sign_url = format!("{base}/v1/{mount_clean}/sign/{key_clean}");

        // Fetch real public key from Vault at boot so `from_signer` verifies
        // that Vault actually holds the CA certificate's private key.
        let req = auth.authorize(http.get(&keys_url))?;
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
        let meta: VaultResponse<Metadata> = resp
            .json()
            .await
            .map_err(|e| format!("Vault key metadata JSON: {}", e.without_url()))?;
        let version_key = key_version
            .or(meta.data.latest_version)
            .ok_or("Vault key metadata missing data.latest_version")?;
        let pub_str = meta
            .data
            .keys
            .get(&version_key)
            .and_then(|v| v.public_key.as_deref())
            .ok_or_else(|| format!("Vault key version {version_key} missing public_key"))?;
        let public_key = parse_vault_public_key(pub_str)?;

        Ok(Self {
            alg,
            public_key,
            sign_url: sign_url.into(),
            key_version,
            auth,
            hash_alg,
            http,
            handle: tokio::runtime::Handle::current(),
        })
    }
}

pub(super) struct VaultAuth {
    pub(super) namespace: Option<String>,
    pub(super) token: Option<secrecy::SecretString>,
    pub(super) token_file: Option<String>,
}

impl VaultAuth {
    fn authorize(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::RequestBuilder, String> {
        let token = self.read_token()?;
        let mut request = request.header("X-Vault-Token", token.expose_secret());
        if let Some(namespace) = &self.namespace {
            request = request.header("X-Vault-Namespace", namespace);
        }
        Ok(request)
    }

    // Re-read the file on every request to pick up Vault Agent token rotation.
    fn read_token(&self) -> Result<secrecy::SecretString, String> {
        if let Some(path) = &self.token_file {
            let raw =
                std::fs::read_to_string(path).map_err(|e| format!("Vault token_file: {e}"))?;
            let raw = secrecy::SecretString::from(raw);
            let trimmed = raw.expose_secret().trim();
            if trimmed.is_empty() {
                return Err("Vault token_file is empty".into());
            }
            return Ok(trimmed.into());
        }
        self.token
            .clone()
            .ok_or_else(|| "missing Vault token".into())
    }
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
        let body = Sign {
            input: STANDARD.encode(message),
            marshaling_algorithm: "asn1",
            hash_algorithm: self.hash_alg,
            key_version: self.key_version,
        };
        let req = self
            .auth
            .authorize(self.http.post(self.sign_url.expose_secret()))
            .map_err(CaError::Signing)?
            .json(&body);
        sign_remote(&self.handle, "Vault Transit", async {
            let resp = req
                .send()
                .await
                .map_err(|e| CaError::Signing(format!("Vault sign: {}", e.without_url())))?;
            if !resp.status().is_success() {
                return Err(CaError::Signing(format!(
                    "Vault sign HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let payload: VaultResponse<Signed> = resp
                .json()
                .await
                .map_err(|e| CaError::Signing(format!("Vault JSON: {}", e.without_url())))?;
            let sig_str = payload.data.signature.as_str();
            let b64 = sig_str.rsplit_once(':').map_or(sig_str, |(_, value)| value);
            STANDARD
                .decode(b64)
                .map_err(|_| CaError::Signing("invalid base64 in Vault signature".into()))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_uses_numeric_versions_and_omits_unspecified_signing_options() {
        let reply: VaultResponse<Metadata> = serde_json::from_str(
            r#"{"data":{"latest_version":2,"keys":{"2":{"public_key":"key"}}}}"#,
        )
        .unwrap();
        assert_eq!(reply.data.keys[&2].public_key.as_deref(), Some("key"));
        let body = serde_json::to_value(Sign {
            input: "AA==".into(),
            marshaling_algorithm: "asn1",
            hash_algorithm: None,
            key_version: None,
        })
        .unwrap();
        assert!(body.get("key_version").is_none());
        assert!(body.get("hash_algorithm").is_none());
    }

    #[test]
    fn token_file_takes_precedence_and_is_reloaded_on_rotation() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let auth = VaultAuth {
            namespace: Some("example".into()),
            token: Some("fallback".into()),
            token_file: Some(file.path().to_str().unwrap().into()),
        };
        let http = crate::outbound::client(Duration::from_secs(1)).unwrap();
        for token in ["first", "second"] {
            std::fs::write(file.path(), format!("{token}\n")).unwrap();
            let req = auth
                .authorize(http.get("https://vault.example"))
                .unwrap()
                .build()
                .unwrap();
            assert_eq!(req.headers()["X-Vault-Token"], token);
            assert_eq!(req.headers()["X-Vault-Namespace"], "example");
        }
        std::fs::write(file.path(), "  ").unwrap();
        assert!(auth.read_token().is_err());
    }
}
