//! What a profile remembers, and where its refresh token lives.

use pgate_common::Identity;
use serde::{Deserialize, Serialize};

use crate::error::{Result, fail};

/// Where the refresh token of a profile lives.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum TokenStore {
    Keyring,
    File,
}

/// `PGATE_TOKEN_STORE`: `auto` (keyring when it works, else a 0600 file),
/// `keyring` or `file`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenStorePreference {
    Auto,
    Keyring,
    File,
}

impl TokenStorePreference {
    pub fn from_env() -> Result<Self> {
        match std::env::var("PGATE_TOKEN_STORE").as_deref() {
            Err(_) | Ok("") | Ok("auto") => Ok(Self::Auto),
            Ok("keyring") => Ok(Self::Keyring),
            Ok("file") => Ok(Self::File),
            Ok(other) => Err(fail(format!(
                "PGATE_TOKEN_STORE must be auto, keyring or file (got `{other}`)"
            ))),
        }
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
