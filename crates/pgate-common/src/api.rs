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
