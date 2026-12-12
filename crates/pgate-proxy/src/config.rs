//! Typed configuration of `pgated`, everything under the `pgate:` key of
//! `application.yaml`.
//!
//! The schema is declared up front so the tasks that follow the bootstrap fill
//! in behaviour, not keys. Plain serde structs (maps, lists and enums read as
//! written) wrapped in [`SerdeConfig`]; `PgateSettings` and nothing else is the
//! injectable bean.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Duration;

mod api;
mod console;
mod databases;
mod key_exchange;
mod listener;
mod recording;
mod state;
mod unset;
mod upstream_auth;
pub use api::*;
pub use console::ConsoleSettings;
pub use databases::*;
pub use key_exchange::KeyExchange;
pub use listener::*;
pub use recording::{ObjectLock, RecordingSettings};
pub use state::*;
pub use upstream_auth::{DatabaseCaSettings, UpstreamAuthMethod};

use pgate_common::{DatabaseName, GroupName, RoleName};
use r2e::prelude::*;
use serde::Deserialize;

#[derive(ConfigProperties, Clone, Debug)]
pub struct RootConfig {
    #[config(section)]
    pub pgate: SerdeConfig<PgateSettings>,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PgateSettings {
    pub devices: crate::devices::DeviceSettings,
    pub listener: ListenerSettings,
    pub listeners: BTreeMap<pgate_common::Protocol, ListenerSettings>,
    pub auth: AuthSettings,
    pub api: ApiSettings,
    pub ca: CaSettings,
    /// The CA of the certificates `pgated` presents to the databases whose
    /// `auth` is `cert`. Never the user CA.
    pub database_ca: DatabaseCaSettings,
    /// Target databases, keyed by the name users type (`pgate db connect <name>`).
    pub databases: BTreeMap<DatabaseName, DatabaseSettings>,
    pub policy: PolicySettings,
    pub store: StoreSettings,
    pub keycloak_sync: KeycloakSyncSettings,
    pub sync_webhook: SyncWebhookSettings,
    pub access_requests: AccessRequestsSettings,
    pub audit: AuditSettings,
    pub recording: RecordingSettings,
    pub console: ConsoleSettings,
}

/// The internal CA that signs user certificates.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CaSettings {
    /// Path or inline PEM of the signing CA certificate, as written by `pgated ca init`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub cert: Option<String>,
    /// Path or inline PEM of the signing CA private key: a file, a mounted secret, or inline PEM.
    #[serde(deserialize_with = "unset::when_empty")]
    pub key: Option<String>,
    /// Paths or inline PEMs of further CA certificates whose user certificates are
    /// still accepted. The signing CA is always trusted; list the previous
    /// CA here while rotating.
    pub trusted: Vec<String>,
    /// Lifetime of an issued user certificate; also the most a client may
    /// ask for. Never zero: `pgated` does not start on `0`.
    pub cert_ttl_secs: NonZeroU64,
}

// Hand-written: `key` (and certificates) may hold inline PEM material.
impl std::fmt::Debug for CaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let trusted: Vec<&str> = self
            .trusted
            .iter()
            .map(|s| crate::pem_source::describe(s))
            .collect();
        f.debug_struct("CaSettings")
            .field(
                "cert",
                &self.cert.as_deref().map(crate::pem_source::describe),
            )
            .field("key", &self.key.as_deref().map(crate::pem_source::describe))
            .field("trusted", &trusted)
            .field("cert_ttl_secs", &self.cert_ttl_secs)
            .finish()
    }
}

impl Default for CaSettings {
    fn default() -> Self {
        Self {
            cert: None,
            key: None,
            trusted: Vec::new(),
            cert_ttl_secs: NonZeroU64::new(8 * 3600).expect("not zero"),
        }
    }
}

/// The audit trail kept in the state store.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AuditSettings {
    /// Write the audit events to the state store, when there is one. They
    /// are on the standard output either way.
    pub store: bool,
    /// Events older than this are dropped from the store. 0: kept forever.
    pub retention_days: u32,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            store: true,
            retention_days: 90,
        }
    }
}

impl AuditSettings {
    pub fn retention(&self) -> Option<Duration> {
        (self.retention_days > 0)
            .then(|| Duration::from_secs(u64::from(self.retention_days) * 24 * 3600))
    }
}

/// Keycloak groups → (database, role).
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySettings {
    pub rules: Vec<PolicyRule>,
    /// What can be held for a time, on request (docs/access/access-requests.md).
    pub requestable: Vec<RequestableRule>,
    /// Path of a YAML file holding more `rules:` and `requestable:`. Unlike the ones above, it
    /// is read again when `pgated` receives `SIGHUP`. An empty path (an unset
    /// `${PGATE_POLICY_FILE:}`) is no file.
    #[serde(deserialize_with = "unset::when_empty")]
    pub file: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Keycloak group path, e.g. `/data/analysts`.
    pub group: GroupName,
    /// Key of `pgate.databases`.
    pub database: DatabaseName,
    /// Postgres roles members of the group may use on that database.
    pub roles: Vec<RoleName>,
}

/// A role nobody of the group holds, and anybody of the group may ask for.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RequestableRule {
    /// Keycloak group whose members may ask.
    pub group: GroupName,
    /// Key of `pgate.databases`.
    pub database: DatabaseName,
    /// Postgres roles a member may ask for on that database.
    pub roles: Vec<RoleName>,
    /// Keycloak groups whose members answer the requests; never their own.
    pub approvers: Vec<GroupName>,
    /// The longest access a request may ask for. Never zero.
    pub max_ttl_secs: NonZeroU64,
}
