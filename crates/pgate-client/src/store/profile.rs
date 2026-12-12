//! What a profile remembers, and where its refresh token lives.

use pgate_common::Identity;
use serde::{Deserialize, Serialize};

use crate::error::{Result, fail};

/// The key of a protected profile lives only in the issuing process.
/// The default for deserializing a legacy profile is deliberately separate
/// from the default for new logins.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyStore {
    #[default]
    File,
    Memory,
    SecureEnclave,
    Tpm,
}

impl KeyStore {
    pub fn from_env() -> Result<Self> {
        let policy = crate::enterprise::policy()?;
        let key = match std::env::var("PGATE_KEY_STORE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("" | "auto") => {
                if cfg!(target_os = "macos") {
                    Ok(Self::SecureEnclave)
                } else if policy.require_hardware_key && cfg!(any(target_os = "linux", windows)) {
                    Ok(Self::Tpm)
                } else {
                    Ok(Self::Memory)
                }
            }
            Ok("tpm") if cfg!(any(target_os = "linux", windows)) => Ok(Self::Tpm),
            Ok("file") => Ok(Self::File),
            Ok("memory") => Ok(Self::Memory),
            Ok("secure-enclave") if cfg!(target_os = "macos") => Ok(Self::SecureEnclave),
            _ => Err(fail(
                "PGATE_KEY_STORE must be memory, secure-enclave (macOS), tpm (Linux/Windows), or file",
            )),
        }?;
        policy.check(key, false)?;
        Ok(key)
    }

    pub fn require_direct(self) -> Result<()> {
        if self == Self::File && Self::from_env()? == Self::File {
            return Ok(());
        }
        Err(fail(
            "direct mTLS requires an explicitly enabled file key. Use pgate db proxy or pgate run",
        ))
    }
}

/// Where the refresh token of a profile lives.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TokenStore {
    Keyring,
    File,
}

/// `PGATE_TOKEN_STORE`: `auto` (system keyring, no fallback),
/// `keyring` or `file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenStorePreference {
    Auto,
    Keyring,
    File,
}

impl TokenStorePreference {
    pub fn from_env() -> Result<Self> {
        let pref = match std::env::var("PGATE_TOKEN_STORE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("") | Ok("auto") => Ok(Self::Keyring),
            Err(_) => Err(fail("invalid PGATE_TOKEN_STORE")),
            Ok("keyring") => Ok(Self::Keyring),
            Ok("file") => Ok(Self::File),
            Ok(other) => Err(fail(format!(
                "PGATE_TOKEN_STORE must be auto, keyring or file (got `{other}`)"
            ))),
        }?;
        crate::enterprise::policy()?.check_token(pref == Self::File)?;
        Ok(pref)
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Profile {
    /// Base URL of the pgated control API.
    pub server: String,
    pub issuer: String,
    pub client_id: String,
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    /// Identity carried by the current certificate.
    pub identity: Identity,
    pub serial: String,
    /// End of validity of the certificate, seconds since the Unix epoch.
    pub not_after: u64,
    #[serde(default)]
    pub key_store: KeyStore,
    pub token_store: TokenStore,
    /// Where the PostgreSQL port of the server is, as of the last login.
    #[serde(default)]
    pub pg: Option<PgEndpoint>,
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub endpoints:
        std::collections::BTreeMap<pgate_common::Protocol, pgate_common::api::EndpointInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub databases: Vec<pgate_common::api::DatabaseAccess>,
    /// Active credential generation under `generations/<generation>/`.
    /// `None` for legacy flat profiles written before generational storage.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<String>,
    /// Keyring account holding the refresh token when `token_store == Keyring`.
    /// `None` falls back to the legacy profile name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_key: Option<String>,
}

impl Profile {
    /// Refuse legacy files until the user signs in again or explicitly
    /// opts into their use. Status and logout remain available.
    pub fn check_storage(&self) -> Result<()> {
        crate::enterprise::policy()?.check(self.key_store, self.token_store == TokenStore::File)?;
        if self.key_store == KeyStore::File && KeyStore::from_env()? != KeyStore::File {
            return Err(fail(
                "this login uses a file key. Run pgate login to create a protected profile, or explicitly set PGATE_KEY_STORE=file",
            ));
        }
        if self.token_store == TokenStore::File
            && self.key_store != KeyStore::File
            && TokenStorePreference::from_env()? != TokenStorePreference::File
        {
            return Err(fail(
                "file token storage disabled. Run pgate login to use the system keyring",
            ));
        }
        Ok(())
    }

    /// Scope lookup to the immutable login and OIDC destinations. Altering
    /// a URL in profile.json cannot redirect a keyring token to another host.
    pub(super) fn bound_account(&self, name: &str, generation: &str) -> String {
        use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
        use sha2::{Digest, Sha256};
        let mut digest = Sha256::new();
        for field in [
            name,
            generation,
            &self.server,
            &self.issuer,
            &self.client_id,
            &self.token_endpoint,
            self.revocation_endpoint.as_deref().unwrap_or(""),
            self.identity.sub.as_str(),
            match self.key_store {
                KeyStore::File => "file",
                KeyStore::Memory => "memory",
                KeyStore::SecureEnclave => "secure-enclave",
                KeyStore::Tpm => "tpm",
            },
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field.as_bytes());
        }
        format!("v2:{}", URL_SAFE_NO_PAD.encode(digest.finalize()))
    }
    /// Account identifier in the system keyring for this profile generation.
    pub fn keyring_account<'a>(&'a self, profile_name: &'a str) -> &'a str {
        self.token_key.as_deref().unwrap_or(profile_name)
    }
}

pub(super) fn is_valid_generation_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PgEndpoint {
    pub host: String,
    pub port: u16,
}

impl Profile {
    pub fn endpoint(&self, protocol: pgate_common::Protocol) -> Result<PgEndpoint> {
        if let Some(e) = self.endpoints.get(&protocol) {
            return crate::session::resolve(&self.server, e.host.clone(), e.port);
        }
        if protocol == pgate_common::Protocol::Postgres
            && let Some(pg) = &self.pg
        {
            return Ok(pg.clone());
        }
        Err(fail("protocol unavailable, renew the login"))
    }
}
