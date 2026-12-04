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
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PgEndpoint {
    pub host: String,
    pub port: u16,
}
