//! Wire types of the control API, shared by `pgated` and the CLI.

use serde::{Deserialize, Serialize};

/// Body of `POST /api/v1/certs`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CertRequest {
    /// PKCS#10 request (PEM). Only its public key is used: the identity comes
    /// from the caller's token.
    pub csr: String,
    /// Requested lifetime. The server caps it and applies its own default
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Answer of `POST /api/v1/certs`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CertResponse {
    /// The signed user certificate (PEM).
    pub certificate: String,
    /// The CA certificates that sign user certificates (PEM bundle).
    pub ca_chain: String,
    /// Serial number: 32 lowercase hexadecimal characters.
    pub serial: String,
    /// End of validity, in seconds since the Unix epoch.
    pub not_after: u64,
}

/// Answer of `GET /api/v1/ca`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CaResponse {
    /// The CA certificates that sign user certificates (PEM bundle).
    pub ca_chain: String,
}

/// Answer of `GET /api/v1/auth`: where and how the CLI logs in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AuthConfigResponse {
    /// OIDC issuer (the Keycloak realm URL).
    pub issuer: String,
    /// Public OIDC client of the CLI.
    pub client_id: String,
}

/// Answer of `GET /api/v1/databases`: what the caller may connect to.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DatabasesResponse {
    /// Sorted by name.
    pub databases: Vec<DatabaseAccess>,
}

/// One database the caller may reach through the proxy.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DatabaseAccess {
    /// The name to connect to (`pgate db connect <name>`, `dbname=<name>`).
    pub name: String,
    /// The PostgreSQL roles the caller may use there.
    pub roles: Vec<String>,
}

/// Answer of `GET /api/v1/proxy`: where the PostgreSQL port is and how to
/// trust it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProxyResponse {
    /// Host of the PostgreSQL port; `None` when it is the host of this API.
    pub host: Option<String>,
    pub port: u16,
    /// CA certificates (PEM) the server certificate of the port chains to;
    /// `None` when clients are expected to trust it already.
    pub ca: Option<String>,
}

/// A revocation lock: the identity gets no certificate and no session.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LockInfo {
    /// Keycloak `sub` of the locked identity.
    pub sub: String,
    /// Its user name, when pgate knows it.
    pub username: Option<String>,
    pub reason: String,
    /// User name of the administrator who locked.
    pub author: String,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    /// End of the lock; `None`: until unlocked.
    pub expires_at: Option<u64>,
}

/// Body of `POST /api/v1/admin/locks`. One of `user` and `sub`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct LockRequest {
    /// User name, for an identity pgate has already seen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Keycloak `sub`: works for anybody, seen or not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    pub reason: String,
    /// Lifetime of the lock; absent: until unlocked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Answer of `POST /api/v1/admin/locks`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LockResponse {
    pub lock: LockInfo,
    /// Sessions closed by the instance that answered. The other instances
    /// close theirs within seconds.
    pub sessions_closed: usize,
}

/// Answer of `GET /api/v1/admin/locks`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LocksResponse {
    pub locks: Vec<LockInfo>,
}

/// One open PostgreSQL session.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    pub id: String,
    pub sub: String,
    pub username: String,
    pub database: String,
    pub role: String,
    pub client_addr: String,
    /// Seconds since the Unix epoch.
    pub started_at: u64,
    /// End of validity of the certificate: the session is closed then.
    pub expires_at: u64,
    /// The pgated instance that holds the session.
    pub instance: String,
}

/// Answer of `GET /api/v1/admin/sessions`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionsResponse {
    pub sessions: Vec<SessionInfo>,
}

/// One event of the audit trail: a certificate, a session, a refusal, a lock…
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AuditEvent {
    /// Milliseconds since the Unix epoch.
    pub at_ms: u64,
    /// The pgated instance that saw it.
    pub instance: String,
    /// `cert_issued`, `pg_session_end`, `identity_locked`…
    pub event: String,
    pub sub: Option<String>,
    pub username: Option<String>,
    /// The session it is about, as `pgate admin sessions` names it.
    pub session: Option<String>,
    pub database: Option<String>,
    /// Everything else the event says: role, addresses, reasons, counts.
    pub detail: serde_json::Map<String, serde_json::Value>,
}

/// What `GET /api/v1/admin/audit` is asked: every field narrows the answer.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditQuery {
    /// User name, as the events carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session: Option<String>,
    /// Seconds since the Unix epoch: nothing older.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub since: Option<u64>,
    /// At most this many events, the most recent ones (100 when absent).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u32>,
}

/// Answer of `GET /api/v1/admin/audit`, most recent first.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct AuditResponse {
    pub events: Vec<AuditEvent>,
    /// `false`: this instance has no state store and answers from its own
    /// memory, which holds the last events only and forgets on restart.
    pub persisted: bool,
}
