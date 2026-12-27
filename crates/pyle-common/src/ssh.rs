//! Wire types for the SSH bastion control API, shared by `pyled`,
//! `pyle-client`, and `pyle-cli`.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::api::InvalidCertRequest;
use crate::authentication::StepUp;
use crate::devices::DeviceProof;
use crate::names::{HostName, OsUser};

/// Kind of resource a session or access request applies to.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    #[default]
    Database,
    Ssh,
}

impl ResourceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Database => "database",
            Self::Ssh => "ssh",
        }
    }
}

/// Body of `POST /api/v1/ssh/certs`.
#[derive(Serialize, Clone, Debug)]
pub struct SshCertRequest {
    pub device_capable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<DeviceProof>,
    /// OpenSSH public key (e.g. `ssh-ed25519 AAAA...`).
    pub public_key: String,
    /// Requested lifetime. The server caps it and applies its own default
    /// when absent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<NonZeroU64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attestation: Option<crate::api::TpmProof>,
}

/// Lenient wire representation of [`SshCertRequest`].
#[derive(Deserialize, Clone, Debug)]
pub struct SshCertBody {
    #[serde(default)]
    pub device_capable: bool,
    #[serde(default)]
    pub device: Option<DeviceProof>,
    pub public_key: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub attestation: Option<crate::api::TpmProof>,
}

impl TryFrom<SshCertBody> for SshCertRequest {
    type Error = InvalidCertRequest;

    fn try_from(body: SshCertBody) -> Result<Self, Self::Error> {
        let ttl_secs = match body.ttl_secs {
            None => None,
            Some(secs) => Some(NonZeroU64::new(secs).ok_or(InvalidCertRequest::Ttl)?),
        };
        Ok(Self {
            device_capable: body.device_capable,
            device: body.device,
            public_key: body.public_key,
            ttl_secs,
            attestation: body.attestation,
        })
    }
}

/// Answer of `POST /api/v1/ssh/certs`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SshCertResponse {
    /// OpenSSH user certificate in authorized_keys/cert line format.
    pub certificate: String,
    /// Serial number (lowercase hex).
    pub serial: String,
    /// End of validity, in seconds since the Unix epoch.
    pub not_after: u64,
    /// Valid principals embedded in the certificate.
    pub principals: Vec<String>,
}

/// Answer of `GET /api/v1/ssh/ca`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SshCaResponse {
    /// Public key of the bastion's SSH host key (for `known_hosts`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bastion_host_key: Option<String>,
    /// Public key of the SSH host CA, if the bastion presents a host cert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ca_public_key: Option<String>,
}

/// Endpoint advertisement for the SSH bastion in `GET /api/v1/proxy`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SshEndpointInfo {
    /// Host clients reach the SSH bastion at; `None` means same host as API.
    pub host: Option<String>,
    pub port: u16,
    /// Bastion's host public key (`ssh-ed25519 AAAA...`) for `known_hosts`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_key: Option<String>,
    /// Host CA public key (`ssh-ed25519 AAAA...`) when the bastion uses a host cert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_ca: Option<String>,
}

/// An OS login held for a time by an approved access request.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemporaryLogin {
    pub login: OsUser,
    pub expires_at: u64,
}

/// An OS login the caller may request temporarily.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestableLogin {
    pub login: OsUser,
    pub max_ttl_secs: NonZeroU64,
}

/// One SSH host the caller may reach through the bastion.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SshHostAccess {
    pub name: HostName,
    pub logins: Vec<OsUser>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub temporary: Vec<TemporaryLogin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requestable: Vec<RequestableLogin>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port_forwarding: Vec<String>,
    /// Which of the listed logins may use the advertised destinations.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwarding_logins: Vec<OsUser>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub step_up: Option<StepUp>,
}

/// Answer of `GET /api/v1/ssh/hosts`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SshHostsResponse {
    pub hosts: Vec<SshHostAccess>,
}
