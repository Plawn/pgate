//! `pgate.ssh`: native SSH bastion listener, OpenSSH CAs, and target hosts.

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::time::Duration;

use pgate_common::{Acr, GroupName, HostName, OsUser};
use serde::Deserialize;

use super::unset;

/// Top-level `pgate.ssh` configuration block.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SshSettings {
    /// Enable the SSH bastion listener and control API routes.
    pub enabled: bool,
    pub listener: SshListenerSettings,
    /// CA signing short-lived OpenSSH user certificates (client → bastion).
    pub user_ca: SshUserCaSettings,
    /// CA signing ephemeral OpenSSH user certificates (bastion → target hosts).
    pub upstream_ca: SshUpstreamCaSettings,
    /// Optional Host CA verifying target host certificates (and/or signing the
    /// bastion's own host key).
    pub host_ca: SshHostCaSettings,
    /// Target SSH hosts, keyed by the logical name users connect to.
    pub hosts: BTreeMap<HostName, SshHostSettings>,
}

/// The SSH bastion listener port (`pgate.ssh.listener`).
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SshListenerSettings {
    /// `host:port` the SSH bastion binds to.
    pub listen: String,
    /// Public hostname advertised in `GET /api/v1/proxy`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub public_host: Option<String>,
    /// Public port advertised in `GET /api/v1/proxy`.
    pub public_port: Option<u16>,
    /// Path or inline OpenSSH private key of the bastion host.
    #[serde(deserialize_with = "unset::when_empty")]
    pub host_key: Option<String>,
    /// Optional OpenSSH host certificate for the bastion's `host_key`.
    #[serde(deserialize_with = "unset::when_empty")]
    pub host_cert: Option<String>,
    /// Expect a PROXY protocol v1/v2 header before the SSH banner.
    pub proxy_protocol: bool,
    /// Maximum concurrent authenticated SSH sessions.
    pub max_sessions: u64,
    /// Budget from TCP accept to end of SSH user authentication.
    pub handshake_timeout_secs: u64,
    /// Grace period for open SSH sessions during shutdown.
    pub drain_timeout_secs: u64,
    /// Hard timeout after `drain_timeout_secs` before dropping remaining tasks.
    pub shutdown_timeout_secs: u64,
}

impl Default for SshListenerSettings {
    fn default() -> Self {
        Self {
            listen: "0.0.0.0:2222".into(),
            public_host: None,
            public_port: None,
            host_key: None,
            host_cert: None,
            proxy_protocol: false,
            max_sessions: 256,
            handshake_timeout_secs: 15,
            drain_timeout_secs: 30,
            shutdown_timeout_secs: 5,
        }
    }
}

impl SshListenerSettings {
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

impl std::fmt::Debug for SshListenerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshListenerSettings")
            .field("listen", &self.listen)
            .field("public_host", &self.public_host)
            .field("public_port", &self.public_port)
            .field(
                "host_key",
                &self.host_key.as_deref().map(crate::pem_source::describe),
            )
            .field(
                "host_cert",
                &self.host_cert.as_deref().map(crate::pem_source::describe),
            )
            .field("proxy_protocol", &self.proxy_protocol)
            .field("max_sessions", &self.max_sessions)
            .finish()
    }
}

/// OpenSSH User CA settings (`pgate.ssh.user_ca`).
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SshUserCaSettings {
    /// Path or inline OpenSSH private key of the user CA.
    #[serde(deserialize_with = "unset::when_empty")]
    pub key: Option<String>,
    /// Additional trusted CA public keys (paths or inline OpenSSH pubkeys) for
    /// zero-downtime CA rotation.
    pub trusted: Vec<String>,
    /// Default and maximum lifetime of issued OpenSSH user certificates.
    pub cert_ttl_secs: NonZeroU64,
}

impl Default for SshUserCaSettings {
    fn default() -> Self {
        Self {
            key: None,
            trusted: Vec::new(),
            cert_ttl_secs: NonZeroU64::new(8 * 3600).expect("not zero"),
        }
    }
}

impl std::fmt::Debug for SshUserCaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshUserCaSettings")
            .field("key", &self.key.as_deref().map(crate::pem_source::describe))
            .field("trusted_count", &self.trusted.len())
            .field("cert_ttl_secs", &self.cert_ttl_secs)
            .finish()
    }
}

/// OpenSSH Upstream CA settings (`pgate.ssh.upstream_ca`).
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct SshUpstreamCaSettings {
    /// Path or inline OpenSSH private key of the upstream CA (`TrustedUserCAKeys`).
    #[serde(deserialize_with = "unset::when_empty")]
    pub key: Option<String>,
    /// Short lifetime of per-session upstream certificates (defaults to 60s).
    pub cert_ttl_secs: NonZeroU64,
}

impl Default for SshUpstreamCaSettings {
    fn default() -> Self {
        Self {
            key: None,
            cert_ttl_secs: NonZeroU64::new(60).expect("not zero"),
        }
    }
}

impl std::fmt::Debug for SshUpstreamCaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshUpstreamCaSettings")
            .field("key", &self.key.as_deref().map(crate::pem_source::describe))
            .field("cert_ttl_secs", &self.cert_ttl_secs)
            .finish()
    }
}

/// OpenSSH Host CA settings (`pgate.ssh.host_ca`).
#[derive(Deserialize, Clone, Default)]
#[serde(default, deny_unknown_fields)]
pub struct SshHostCaSettings {
    /// Path or inline OpenSSH public key(s) of the Host CA(s) verifying target
    /// host certificates.
    #[serde(deserialize_with = "unset::when_empty")]
    pub pub_key: Option<String>,
}

impl std::fmt::Debug for SshHostCaSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshHostCaSettings")
            .field(
                "pub_key",
                &self.pub_key.as_deref().map(crate::pem_source::describe),
            )
            .finish()
    }
}

/// Port forwarding allowlist for a target SSH host.
#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct PortForwardSettings {
    /// Allowed `host:port` (or `cidr:port`, or `host:*`) destinations for
    /// `direct-tcpip` (`ssh -L`). Empty means port forwarding is disabled.
    pub allowed_targets: Vec<String>,
}

/// One target SSH host (`pgate.ssh.hosts.<name>`).
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshHostSettings {
    /// Hostname or IP address of the upstream SSH server.
    pub address: String,
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Pinned OpenSSH public key of the target host (inline or file path).
    /// Required when `pgate.ssh.host_ca.pub_key` is not configured.
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub host_key: Option<String>,
    /// Expected principals when verifying a target host certificate against
    /// `host_ca`. Defaults to `[address, <host_key_name>]`.
    #[serde(default)]
    pub host_principals: Vec<String>,
    /// OS logins `pgated` may open sessions as on this host.
    #[serde(default)]
    pub logins: Vec<OsUser>,
    /// TCP port forwarding (`direct-tcpip`) allowlist.
    #[serde(default)]
    pub port_forwarding: PortForwardSettings,
    /// Connect + handshake timeout to the upstream SSH server.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Record interactive PTY / exec sessions to the S3 recording archive.
    #[serde(default)]
    pub record_sessions: bool,
    /// Also record client stdin keystrokes (disabled by default for password privacy).
    #[serde(default)]
    pub record_input: bool,
    /// Required `acr` authentication levels (step-up).
    #[serde(default)]
    pub require_acr: Vec<Acr>,
    /// Maximum age of the user's OIDC authentication (step-up).
    #[serde(default)]
    pub max_auth_age_secs: Option<NonZeroU64>,
}

fn default_ssh_port() -> u16 {
    22
}

fn default_connect_timeout_secs() -> u64 {
    10
}

/// Policy rule granting Keycloak group members SSH access to a host.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshPolicyRule {
    pub group: GroupName,
    pub host: HostName,
    pub logins: Vec<OsUser>,
    #[serde(default)]
    pub allow_port_forwarding: bool,
}

/// Policy rule allowing Keycloak group members to request temporary SSH logins.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SshRequestableRule {
    pub group: GroupName,
    pub host: HostName,
    pub logins: Vec<OsUser>,
    pub approvers: Vec<GroupName>,
    pub max_ttl_secs: NonZeroU64,
}
