//! Typed configuration of `pyled`, everything under the `pyle:` key of
//! `application.yaml`.
//!
//! The schema is declared up front so the tasks that follow the bootstrap fill
//! in behaviour, not keys. Plain serde structs (maps, lists and enums read as
//! written) wrapped in [`SerdeConfig`]; `PyleSettings` and nothing else is the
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
mod ssh;
mod state;
mod unset;
mod upstream_auth;
pub use api::*;
pub use console::ConsoleSettings;
pub use databases::*;
pub use key_exchange::KeyExchange;
pub use listener::*;
pub use recording::{ObjectLock, RecordingSettings};
pub use ssh::*;
pub use state::*;
pub use upstream_auth::{DatabaseCaSettings, UpstreamAuthMethod};

use pyle_common::{DatabaseName, InstanceName};
use r2e::prelude::*;
use serde::Deserialize;

/// Validates that a sensitive outbound URL uses `https://` (allowing `http://`
/// only for loopback addresses in local development).
pub fn validate_https_url(field: &str, raw: &str) -> Result<url::Url, String> {
    let parsed = url::Url::parse(raw).map_err(|e| format!("{field}: invalid URL: {e}"))?;
    let is_loopback = parsed
        .host_str()
        .is_some_and(|h| matches!(h, "localhost" | "127.0.0.1" | "::1" | "[::1]"));
    if parsed.scheme() != "https" && !(parsed.scheme() == "http" && is_loopback) {
        return Err(format!(
            "{field} must use https:// (http:// is allowed for loopback only)"
        ));
    }
    Ok(parsed)
}

#[derive(ConfigProperties, Clone, Debug)]
pub struct RootConfig {
    #[config(section)]
    pub pyle: SerdeConfig<PyleSettings>,
}

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PyleSettings {
    pub devices: crate::devices::DeviceSettings,
    pub listener: ListenerSettings,
    pub listeners: BTreeMap<pyle_common::Protocol, ListenerSettings>,
    pub auth: AuthSettings,
    pub api: ApiSettings,
    pub ca: CaSettings,
    /// The CA of the certificates `pyled` presents to the databases whose
    /// `auth` is `cert`. Never the user CA.
    pub database_ca: DatabaseCaSettings,
    /// Target databases, keyed by the name users type (`pyle db connect <name>`).
    pub databases: BTreeMap<DatabaseName, DatabaseSettings>,
    /// Physical database instances hosting multiple logical databases that
    /// inherit connection, auth, observability and role settings.
    pub instances: BTreeMap<InstanceName, InstanceSettings>,
    /// Optional native SSH bastion configuration.
    pub ssh: SshSettings,
    pub policy: PolicySettings,
    pub store: StoreSettings,
    pub keycloak_sync: KeycloakSyncSettings,
    pub sync_webhook: SyncWebhookSettings,
    pub scim: ScimSettings,
    pub access_requests: AccessRequestsSettings,
    pub audit: AuditSettings,
    pub recording: RecordingSettings,
    pub console: ConsoleSettings,
}

/// SCIM 2.0 provisioning server (`/scim/v2`). Disabled when `bearer_token` is unset.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ScimSettings {
    #[serde(deserialize_with = "unset::secret")]
    pub bearer_token: Option<secrecy::SecretString>,
    /// Allow falling back to `userName` as the canonical OIDC `sub` when `externalId`
    /// is absent. Disabled by default to prevent SCIM/OIDC subject mismatches.
    pub allow_username_as_sub: bool,
}

/// The internal CA that signs user certificates.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct CaSettings {
    /// Path or inline PEM of the signing CA certificate, as written by `pyled ca init`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub cert: Option<String>,
    /// Path or inline PEM of the signing CA private key: a file, a mounted secret, or inline PEM.
    /// Omit when `signer` is set (Vault Transit, AWS KMS, or PKCS#11).
    #[serde(deserialize_with = "unset::secret")]
    pub key: Option<secrecy::SecretString>,
    /// Optional remote KMS / HSM signer replacing `key`.
    pub signer: Option<crate::kms::CaSignerConfig>,
    /// Paths or inline PEMs of further CA certificates whose user certificates are
    /// still accepted. The signing CA is always trusted; list the previous
    /// CA here while rotating.
    pub trusted: Vec<String>,
    /// Lifetime of an issued user certificate; also the most a client may
    /// ask for. Never zero: `pyled` does not start on `0`.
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
            .field("key", &self.key)
            .field("signer", &self.signer)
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
            signer: None,
            trusted: Vec::new(),
            cert_ttl_secs: NonZeroU64::new(8 * 3600).expect("not zero"),
        }
    }
}

/// The audit trail kept in the state store and optionally forwarded to SIEMs.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AuditSettings {
    pub redact_content: bool,
    pub spool: Option<crate::audit::spool::Settings>,
    /// Write the audit events to the state store, when there is one. They
    /// are on the standard output either way.
    pub store: bool,
    /// Events older than this are dropped from the store. 0: kept forever.
    pub retention_days: u32,
    /// Optional SIEM sinks (HTTP batch / Splunk HEC / Datadog, OTLP, Syslog TLS).
    pub siem: Vec<crate::audit::siem::SiemSinkConfig>,
}

impl Default for AuditSettings {
    fn default() -> Self {
        Self {
            store: true,
            retention_days: 90,
            redact_content: false,
            spool: None,
            siem: Vec::new(),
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
    /// Complete candidate database policy. Evaluated for audit only.
    pub observe: Option<pyle_policy::Rules>,
    #[serde(deserialize_with = "pyle_policy::deserialize_rules")]
    pub rules: Vec<PolicyRule>,
    /// What can be held for a time, on request (docs/access/access-requests.md).
    #[serde(deserialize_with = "pyle_policy::deserialize_requestable")]
    pub requestable: Vec<RequestableRule>,
    /// SSH bastion access rules: Keycloak groups → (host, OS logins).
    pub ssh_rules: Vec<SshPolicyRule>,
    /// SSH logins that group members may request temporarily.
    pub ssh_requestable: Vec<SshRequestableRule>,
    /// Path of a YAML file holding more `rules:` and `requestable:`. Unlike the ones above, it
    /// is read again when `pyled` receives `SIGHUP`. An empty path (an unset
    /// `${PYLE_POLICY_FILE:}`) is no file.
    #[serde(deserialize_with = "unset::when_empty")]
    pub file: Option<String>,
}

pub use pyle_policy::{PolicyRule, RequestableRule};
