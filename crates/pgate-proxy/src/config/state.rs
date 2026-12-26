//! `pgate.store`, `pgate.keycloak_sync`, `pgate.sync_webhook` and
//! `pgate.access_requests`.

use std::time::Duration;

use serde::Deserialize;

/// The state store (locks, sessions, audit).
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct StoreSettings {
    /// `postgres://…` URL of the state database. Unset or empty: state is
    /// kept in memory, which suits one instance and loses locks on restart.
    pub url: Option<String>,
    /// How often the locks are read again from the store, on top of the
    /// notifications that follow every change.
    pub resync_secs: u64,
    /// How old the last successful read may be before `pgated` stops
    /// trusting it: past that, new connections and certificates are refused.
    pub max_staleness_secs: u64,
    /// Budget to reach the store at boot.
    pub connect_timeout_secs: u64,
}

impl Default for StoreSettings {
    fn default() -> Self {
        Self {
            url: None,
            resync_secs: 3,
            max_staleness_secs: 15,
            connect_timeout_secs: 5,
        }
    }
}

impl StoreSettings {
    pub fn url(&self) -> Option<&str> {
        self.url.as_deref().filter(|url| !url.trim().is_empty())
    }

    pub fn resync_interval(&self) -> Duration {
        Duration::from_secs(self.resync_secs.max(1))
    }

    pub fn max_staleness(&self) -> Duration {
        Duration::from_secs(self.max_staleness_secs)
    }
}

// Hand-written: the URL carries the store password.
impl std::fmt::Debug for StoreSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoreSettings")
            .field("url", &self.url.as_ref().map(|_| "<redacted>"))
            .field("resync_secs", &self.resync_secs)
            .field("max_staleness_secs", &self.max_staleness_secs)
            .finish()
    }
}

/// Following Keycloak between two logins: disabled or deleted users, groups
/// taken away (see `directory_sync`).
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct KeycloakSyncSettings {
    /// Confidential client `pgated` asks Keycloak as (client credentials).
    /// Its service account needs to read users and their groups, nothing
    /// else: the `view-users` role of `realm-management`.
    pub client_id: String,
    /// Its secret. Unset or empty: Keycloak is not followed, and a change
    /// there only shows when certificates expire. Use a `${VAR}` placeholder.
    pub client_secret: Option<String>,
    /// How often the identities holding a certificate or a session are
    /// looked up. Bounds how long a change in Keycloak takes to show.
    pub interval_secs: u64,
    /// Budget of one request to Keycloak.
    pub timeout_secs: u64,
    /// Admin API of the realm (`…/admin/realms/<realm>`); defaults to
    /// `auth.issuer` with `/realms/` turned into `/admin/realms/`. Tokens are
    /// asked on the same host.
    pub admin_url: Option<String>,
}

impl Default for KeycloakSyncSettings {
    fn default() -> Self {
        Self {
            client_id: "pgate-sync".into(),
            client_secret: None,
            interval_secs: 30,
            timeout_secs: 5,
            admin_url: None,
        }
    }
}

impl KeycloakSyncSettings {
    pub fn client_secret(&self) -> Option<&str> {
        self.client_secret
            .as_deref()
            .filter(|secret| !secret.is_empty())
    }

    pub fn interval(&self) -> Duration {
        Duration::from_secs(self.interval_secs.max(1))
    }

    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.timeout_secs.max(1))
    }
}

// Hand-written: a derived `Debug` would print the secret in boot logs.
impl std::fmt::Debug for KeycloakSyncSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeycloakSyncSettings")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
            .field("interval_secs", &self.interval_secs)
            .field("timeout_secs", &self.timeout_secs)
            .field("admin_url", &self.admin_url)
            .finish()
    }
}

/// The directory telling of a change, instead of being asked
/// (`POST /api/v1/sync/users`, see `controllers::sync`).
#[derive(Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SyncWebhookSettings {
    /// What the caller presents as a bearer token. Unset or empty: the route
    /// does not exist. Use a `${VAR}` placeholder.
    #[serde(deserialize_with = "super::unset::when_empty")]
    pub secret: Option<String>,
}

// Hand-written: a derived `Debug` would print the secret in boot logs.
impl std::fmt::Debug for SyncWebhookSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyncWebhookSettings")
            .field("secret", &self.secret.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Payload format sent to `pgate.access_requests.webhook_url`.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum WebhookFormat {
    #[default]
    Generic,
    SlackBlocks,
    TeamsAdaptiveCard,
}

/// Access requests (docs/access/access-requests.md). What can be asked for and who
/// answers is in the policy; this is about telling people.
#[derive(Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct AccessRequestsSettings {
    /// Where a new request is announced: a JSON `POST` a Slack incoming
    /// webhook understands. Unset or empty: nobody is told.
    #[serde(deserialize_with = "super::unset::when_empty")]
    pub webhook_url: Option<String>,
    /// Payload format (`generic`, `slack_blocks`, or `teams_adaptive_card`).
    pub webhook_format: WebhookFormat,
    /// How long the announcement may take before it is given up.
    pub webhook_timeout_secs: Option<std::num::NonZeroU64>,
    /// Slack Signing Secret for verifying interactive callbacks on
    /// `POST /api/v1/integrations/slack/actions`.
    #[serde(deserialize_with = "super::unset::when_empty")]
    pub slack_signing_secret: Option<String>,
    /// Shared secret for verifying Teams / Power Automate callbacks on
    /// `POST /api/v1/integrations/teams/actions`.
    #[serde(deserialize_with = "super::unset::when_empty")]
    pub teams_webhook_secret: Option<String>,
}

impl AccessRequestsSettings {
    pub fn webhook_timeout(&self) -> Duration {
        Duration::from_secs(self.webhook_timeout_secs.map_or(5, |secs| secs.get()))
    }
}

// Hand-written: the URL of an incoming webhook and signing secrets are sensitive.
impl std::fmt::Debug for AccessRequestsSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccessRequestsSettings")
            .field("webhook_url", &self.webhook_url.as_ref().map(|_| "<redacted>"))
            .field("webhook_format", &self.webhook_format)
            .field("webhook_timeout_secs", &self.webhook_timeout_secs)
            .field("slack_interactive", &self.slack_signing_secret.is_some())
            .field("teams_interactive", &self.teams_webhook_secret.is_some())
            .finish()
    }
}
