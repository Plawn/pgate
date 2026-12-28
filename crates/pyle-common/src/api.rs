//! Wire types of the control API, shared by `pyled` and the CLI.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

pub use crate::access::{
    AccessRequest, AccessRequestBody, AccessRequestsResponse, DenyBody, InvalidAccessRequest,
    NewAccessRequest, RequestState, RequestableRole, TemporaryRole,
};
use crate::authentication::StepUp;
pub use crate::lock::{InvalidLockRequest, LockBody, LockRequest, LockTarget};
use crate::names::{DatabaseName, RoleName, SessionId, Sub, Username};

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct TpmChallenge {
    pub challenge: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct TpmProof {
    pub attestation: String,
    pub signature: String,
}

/// Body of `POST /api/v1/certs`.
#[derive(Serialize, Clone, Debug)]
pub struct CertRequest {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegation: Option<crate::identity::Delegation>,
    pub device_capable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<crate::devices::DeviceProof>,
    /// PKCS#10 request (PEM). Only its public key is used: the identity comes
    /// from the caller's token.
    pub csr: String,
    /// Requested lifetime. The server caps it and applies its own default
    /// when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<TpmProof>,
}

/// [`CertRequest`] as it comes off the wire, before it is checked: the
/// server answers `400` with the reason, not a deserialization error.
#[derive(Deserialize, Clone, Debug)]
pub struct CertBody {
    #[serde(default)]
    pub delegation: Option<crate::identity::Delegation>,
    #[serde(default)]
    pub device_capable: bool,
    #[serde(default)]
    pub device: Option<crate::devices::DeviceProof>,
    pub csr: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub attestation: Option<TpmProof>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum InvalidCertRequest {
    #[error("ttl_secs must be greater than 0")]
    Ttl,
}

impl TryFrom<CertBody> for CertRequest {
    type Error = InvalidCertRequest;

    fn try_from(body: CertBody) -> Result<Self, Self::Error> {
        let ttl_secs = match body.ttl_secs {
            None => None,
            Some(secs) => Some(NonZeroU64::new(secs).ok_or(InvalidCertRequest::Ttl)?),
        };
        Ok(Self {
            delegation: body.delegation,
            device: body.device,
            device_capable: body.device_capable,
            csr: body.csr,
            attestation: body.attestation,
            ttl_secs,
        })
    }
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

/// Answer of `GET /api/v1/console`: where and how the web console logs in.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConsoleConfigResponse {
    /// OIDC issuer (the Keycloak realm URL).
    pub issuer: String,
    /// Public OIDC client of the console.
    pub client_id: String,
}

/// Answer of `GET /api/v1/admin/console`: the administrator the console is
/// open for.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ConsoleSessionResponse {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    pub username: Username,
    /// Version of the `pyled` that answers.
    pub version: String,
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
    #[serde(default = "postgres")]
    pub engine: crate::Engine,
    #[serde(default = "pg_protocols")]
    pub protocols: Vec<crate::Protocol>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_only_roles: Vec<RoleName>,
    /// The name to connect to (`pyle db connect <name>`, `dbname=<name>`).
    pub name: DatabaseName,
    /// The PostgreSQL roles the caller may use there.
    pub roles: Vec<RoleName>,
    /// Those of `roles` held for a time only, by an approved access request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporary: Vec<TemporaryRole>,
    /// The roles the caller does not hold and may ask for
    /// (`pyle request create`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requestable: Vec<RequestableRole>,
    /// What the database asks of the caller's authentication, when a valid
    /// certificate is not enough (`pyle login --step-up`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<StepUp>,
}

/// Answer of `GET /api/v1/proxy`: where the PostgreSQL port is and how to
/// trust it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ProxyResponse {
    #[serde(default)]
    pub endpoints: std::collections::BTreeMap<crate::Protocol, EndpointInfo>,
    /// SSH bastion endpoint when enabled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<crate::ssh::SshEndpointInfo>,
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
    pub sub: Sub,
    /// Its user name, when pyle knows it.
    pub username: Option<Username>,
    pub reason: String,
    /// User name of the administrator who locked.
    pub author: Username,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    /// End of the lock; `None`: until unlocked.
    pub expires_at: Option<u64>,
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

/// One open session (database or SSH).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    #[serde(default)]
    pub resource_kind: crate::ResourceKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<crate::DeviceId>,
    #[serde(default = "postgres")]
    pub engine: crate::Engine,
    #[serde(default = "pg_protocol")]
    pub protocol: crate::Protocol,
    pub id: SessionId,
    pub sub: Sub,
    pub username: Username,
    pub database: DatabaseName,
    pub role: RoleName,
    pub client_addr: String,
    /// Seconds since the Unix epoch.
    pub started_at: u64,
    /// End of validity of the certificate: the session is closed then.
    pub expires_at: u64,
    /// The pyled instance that holds the session.
    pub instance: String,
    /// What the client said it is in its startup message (`psql`,
    /// `pyle-mcp/claude-code`…), cut to 63 bytes, control characters
    /// replaced. Chosen by the client: a declaration, not a proof. Absent
    /// when it stated none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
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
    /// The pyled instance that saw it.
    pub instance: String,
    /// `cert_issued`, `pg_session_end`, `identity_locked`…
    pub event: String,
    pub sub: Option<String>,
    pub username: Option<String>,
    /// The session it is about, as `pyle admin sessions` names it.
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

pub(crate) fn postgres() -> crate::Engine {
    crate::Engine::Postgres
}
pub(crate) fn pg_protocol() -> crate::Protocol {
    crate::Protocol::Postgres
}
fn pg_protocols() -> Vec<crate::Protocol> {
    vec![pg_protocol()]
}
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EndpointInfo {
    pub host: Option<String>,
    pub port: u16,
    pub ca: Option<String>,
}

pub type RevokeDelegation = crate::decision::DecisionRequest<crate::CertificateSerial>;

/// A delegated certificate has a single subject, database and role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lease {
    pub serial: String,
    pub subject: Sub,
    pub database_name: DatabaseName,
    pub role_name: RoleName,
    pub device_id: Option<crate::DeviceId>,
    pub expires_at: i64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DelegationsResponse {
    pub shared: bool,
    pub delegations: Vec<Lease>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum RevocationResponse {
    Revoked { id: crate::CertificateSerial },
}
