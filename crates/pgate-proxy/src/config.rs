//! Typed configuration of `pgated`, everything under the `pgate:` key of
//! `application.yaml`.
//!
//! The schema is declared up front so the tasks that follow the bootstrap fill
//! in behaviour, not keys. Plain serde structs (maps, lists and enums read as
//! written) wrapped in [`SerdeConfig`]; `PgateSettings` and nothing else is the
//! injectable bean.

use std::collections::BTreeMap;
use std::time::Duration;

mod upstream_auth;
pub use upstream_auth::{DatabaseCaSettings, UpstreamAuthMethod};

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
    pub listener: ListenerSettings,
    pub auth: AuthSettings,
    pub api: ApiSettings,
    pub ca: CaSettings,
    /// The CA of the certificates `pgated` presents to the databases whose
    /// `auth` is `cert`. Never the user CA.
    pub database_ca: DatabaseCaSettings,
    /// Target databases, keyed by the name users type (`pgate db connect <name>`).
    pub databases: BTreeMap<String, DatabaseSettings>,
    pub policy: PolicySettings,
    pub store: StoreSettings,
    pub keycloak_sync: KeycloakSyncSettings,
    pub audit: AuditSettings,
}

/// The PostgreSQL port.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct ListenerSettings {
    /// `host:port` the PostgreSQL port binds to.
    pub listen: String,
    /// Path of the server certificate presented to clients (PEM chain, leaf
    /// first). Required: the port only speaks TLS.
    pub tls_cert: Option<String>,
    /// Path of its private key (PEM).
    pub tls_key: Option<String>,
    /// Path of the CA bundle (PEM) `tls_cert` chains to, handed to clients by
    /// `GET /api/v1/proxy` so they can verify the port. Leave unset when the
    /// certificate comes from a CA client machines already trust.
    pub tls_ca: Option<String>,
    /// Host clients reach the PostgreSQL port at, when it is not the host of
    /// the control API (another DNS name, a TCP load balancer).
    pub public_host: Option<String>,
    /// Port clients reach it at, when it is not the one of `listen`.
    pub public_port: Option<u16>,
    /// Every connection starts with a PROXY protocol header (v1 or v2), whose
    /// source address is the client's in the audit. For a port that only a
    /// load balancer reaches: the header is believed as it comes.
    pub proxy_protocol: bool,
    /// Authenticated sessions open at once; further ones are refused.
    pub max_sessions: u64,
    /// Budget from accept to the end of authentication.
    pub handshake_timeout_secs: u64,
    /// How long open sessions may go on once `pgated` was asked to stop.
    /// No connection is accepted in the meantime; a session still open at
    /// the end is told to reconnect and closed. `0`: closed at once.
    pub drain_timeout_secs: u64,
    /// How long the sessions then get to close, before they are dropped.
    pub shutdown_timeout_secs: u64,
}

impl Default for ListenerSettings {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:6432".into(),
            tls_cert: None,
            tls_key: None,
            tls_ca: None,
            public_host: None,
            public_port: None,
            proxy_protocol: false,
            max_sessions: 512,
            handshake_timeout_secs: 10,
            drain_timeout_secs: 30,
            shutdown_timeout_secs: 5,
        }
    }
}

impl ListenerSettings {
    pub fn handshake_timeout(&self) -> Duration {
        Duration::from_secs(self.handshake_timeout_secs)
    }

    pub fn drain_timeout(&self) -> Duration {
        Duration::from_secs(self.drain_timeout_secs)
    }

    pub fn shutdown_timeout(&self) -> Duration {
        Duration::from_secs(self.shutdown_timeout_secs)
    }
}

/// Validation of the Keycloak access tokens presented to the control API.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSettings {
    /// Expected `iss`: the realm URL, exactly as Keycloak advertises it.
    pub issuer: String,
    /// JWKS endpoint; defaults to `<issuer>/protocol/openid-connect/certs`.
    pub jwks_url: Option<String>,
    /// Expected `aud`. Also the client whose roles carry [`Self::admin_role`].
    pub audience: String,
    /// Client role (on the `audience` client) that makes a user a pgate admin.
    pub admin_role: String,
    /// Public OIDC client the CLI logs in with; advertised by `GET /api/v1/auth`.
    pub cli_client_id: String,
    /// Clock skew tolerated on `exp` / `nbf`.
    pub leeway_secs: u64,
    /// Accept an `http://` JWKS URL. Local development only: on plain HTTP a
    /// network attacker can substitute the signing keys.
    pub allow_insecure_jwks_url: bool,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            jwks_url: None,
            audience: "pgate-api".into(),
            admin_role: "pgate-admin".into(),
            cli_client_id: "pgate-cli".into(),
            leeway_secs: 30,
            allow_insecure_jwks_url: false,
        }
    }
}

impl AuthSettings {
    pub fn jwks_url(&self) -> String {
        match self.jwks_url.as_deref() {
            Some(url) if !url.is_empty() => url.to_owned(),
            _ => format!(
                "{}/protocol/openid-connect/certs",
                self.issuer.trim_end_matches('/')
            ),
        }
    }
}

/// The HTTP control API.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct ApiSettings {
    /// Log the leftmost `X-Forwarded-For` address as the client address.
    /// Enable only behind a reverse proxy that overwrites the header.
    pub trust_forwarded_for: bool,
    /// Certificates one identity may request.
    pub cert_rate_limit: RateLimitSettings,
    /// Requests one identity may send to the admin routes and to the list of
    /// databases.
    pub rate_limit: RateLimitSettings,
    /// Refused tokens one client address may present.
    pub auth_failure_rate_limit: RateLimitSettings,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self {
            trust_forwarded_for: false,
            cert_rate_limit: RateLimitSettings::default(),
            rate_limit: RateLimitSettings {
                max: 300,
                window_secs: 60,
            },
            auth_failure_rate_limit: RateLimitSettings {
                max: 30,
                window_secs: 60,
            },
        }
    }
}

/// A budget: `max` per `window_secs`. The default is the one of certificates.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSettings {
    /// 0 disables the limit.
    pub max: u64,
    pub window_secs: u64,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            max: 10,
            window_secs: 60,
        }
    }
}

/// The internal CA that signs user certificates.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct CaSettings {
    /// Path of the signing CA certificate (PEM), as written by `pgated ca init`.
    pub cert: Option<String>,
    /// Path of the signing CA private key (PEM): a file or a mounted secret.
    pub key: Option<String>,
    /// Paths of further CA certificates (PEM) whose user certificates are
    /// still accepted. The signing CA is always trusted; list the previous
    /// CA here while rotating.
    pub trusted: Vec<String>,
    /// Lifetime of an issued user certificate; also the most a client may
    /// ask for.
    pub cert_ttl_secs: u64,
}

impl Default for CaSettings {
    fn default() -> Self {
        Self {
            cert: None,
            key: None,
            trusted: Vec::new(),
            cert_ttl_secs: 8 * 3600,
        }
    }
}

/// One target database.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSettings {
    pub host: String,
    #[serde(default = "default_pg_port")]
    pub port: u16,
    /// Database name on the target; defaults to the map key.
    pub dbname: Option<String>,
    #[serde(default)]
    pub tls: UpstreamTls,
    /// CA bundle (PEM) the target's certificate must chain to.
    pub tls_ca: Option<String>,
    /// How `pgated` logs in to the target.
    #[serde(default)]
    pub auth: UpstreamAuthMethod,
    /// Postgres roles the proxy may log in as, with their credentials.
    #[serde(default)]
    pub roles: BTreeMap<String, RoleSettings>,
    /// Budget to reach the target and log in, before the client is told the
    /// database is unreachable.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Writes the text of every statement sent to this database in the audit
    /// trail, with who sent it. Never the values of bound parameters; the
    /// values written in the SQL itself are part of the text.
    #[serde(default)]
    pub log_queries: bool,
    /// A statement longer than this many bytes is cut in the audit trail.
    #[serde(default = "default_log_queries_max_bytes")]
    pub log_queries_max_bytes: usize,
}

impl DatabaseSettings {
    /// A target reached without TLS and with no role yet. For a database on
    /// the same host, and for tests.
    pub fn plaintext(host: &str, port: u16) -> Self {
        Self {
            host: host.to_owned(),
            port,
            dbname: None,
            tls: UpstreamTls::Disable,
            tls_ca: None,
            auth: UpstreamAuthMethod::Scram,
            roles: BTreeMap::new(),
            connect_timeout_secs: default_connect_timeout_secs(),
            log_queries: false,
            log_queries_max_bytes: default_log_queries_max_bytes(),
        }
    }
}

fn default_pg_port() -> u16 {
    5432
}

fn default_connect_timeout_secs() -> u64 {
    10
}

fn default_log_queries_max_bytes() -> usize {
    4096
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

#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum UpstreamTls {
    Disable,
    /// TLS with certificate and hostname verification.
    #[default]
    VerifyFull,
}

#[derive(Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RoleSettings {
    /// Password of the role on the target. Use a `${VAR}` placeholder.
    pub password: Option<String>,
}

// Hand-written: a derived `Debug` would print the password in boot logs.
impl std::fmt::Debug for RoleSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RoleSettings")
            .field("password", &self.password.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

/// Keycloak groups → (database, role).
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PolicySettings {
    pub rules: Vec<PolicyRule>,
    /// Path of a YAML file holding more `rules:`. Unlike the ones above, it
    /// is read again when `pgated` receives `SIGHUP`.
    pub file: Option<String>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Keycloak group path, e.g. `/data/analysts`.
    pub group: String,
    /// Key of `pgate.databases`.
    pub database: String,
    /// Postgres roles members of the group may use on that database.
    pub roles: Vec<String>,
}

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
/// taken away (see `keycloak_sync`).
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
