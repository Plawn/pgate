//! Validated catalog of target SSH hosts (`pgate.ssh.hosts`).

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use pgate_common::{HostName, OsUser, StepUp};
use r2e::prelude::*;
use ssh_key::PublicKey;

use super::ca::{SshCa, read_openssh_line};
use crate::config::{PgateSettings, SshHostSettings};

/// How `pgated` verifies an upstream target's SSH host key.
#[derive(Clone, Debug)]
pub enum TargetHostVerify {
    /// Target presents a host key matching this exact pinned public key.
    Pinned(PublicKey),
    /// Target presents an OpenSSH host certificate signed by `pgate.ssh.host_ca`
    /// with one of `principals`.
    HostCa { principals: Vec<String> },
    /// Accept either the pinned key OR a valid host certificate from `host_ca`.
    PinnedOrHostCa {
        pinned: PublicKey,
        principals: Vec<String>,
    },
}

/// A parsed `host:port` (or `cidr:port` / `host:*`) rule for `direct-tcpip`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortForwardTarget {
    pub raw: String,
    host: HostMatcher,
    port: PortMatcher,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum HostMatcher {
    Exact(String),
    Cidr { net: IpAddr, prefix: u8 },
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PortMatcher {
    Any,
    Exact(u16),
}

impl PortForwardTarget {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let (host_part, port_part) = trimmed
            .rsplit_once(':')
            .ok_or_else(|| format!("invalid port forwarding target {raw:?}: expected host:port"))?;
        if host_part.is_empty() {
            return Err(format!("invalid port forwarding target {raw:?}: empty host"));
        }
        let port = if port_part == "*" {
            PortMatcher::Any
        } else {
            let p: u16 = port_part
                .parse()
                .map_err(|_| format!("invalid port in {raw:?}"))?;
            if p == 0 {
                return Err(format!("port 0 is not allowed in {raw:?}"));
            }
            PortMatcher::Exact(p)
        };
        let host_clean = host_part
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(host_part);
        let host = if let Some((ip_str, prefix_str)) = host_clean.split_once('/') {
            let net: IpAddr = ip_str
                .parse()
                .map_err(|_| format!("invalid CIDR IP in {raw:?}"))?;
            let prefix: u8 = prefix_str
                .parse()
                .map_err(|_| format!("invalid CIDR prefix in {raw:?}"))?;
            let max_prefix = match net {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            if prefix > max_prefix {
                return Err(format!("CIDR prefix /{prefix} out of range in {raw:?}"));
            }
            HostMatcher::Cidr { net, prefix }
        } else {
            HostMatcher::Exact(host_clean.to_ascii_lowercase())
        };
        Ok(Self {
            raw: trimmed.to_owned(),
            host,
            port,
        })
    }

    pub fn matches(&self, target_host: &str, target_port: u16) -> bool {
        let port_ok = match self.port {
            PortMatcher::Any => true,
            PortMatcher::Exact(p) => p == target_port,
        };
        if !port_ok {
            return false;
        }
        match &self.host {
            HostMatcher::Exact(expected) => target_host.eq_ignore_ascii_case(expected),
            HostMatcher::Cidr { net, prefix } => {
                let Ok(ip) = target_host.parse::<IpAddr>() else {
                    return false;
                };
                cidr_contains(*net, *prefix, ip)
            }
        }
    }
}

fn cidr_contains(net: IpAddr, prefix: u8, ip: IpAddr) -> bool {
    match (net, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(n) & mask) == (u32::from(i) & mask)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) => {
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(n) & mask) == (u128::from(i) & mask)
        }
        _ => false,
    }
}

/// One validated target SSH host.
#[derive(Clone, Debug)]
pub struct SshHost {
    pub name: HostName,
    pub address: String,
    pub port: u16,
    pub verify: TargetHostVerify,
    pub logins: BTreeSet<OsUser>,
    pub port_forwarding: Vec<PortForwardTarget>,
    pub connect_timeout: Duration,
    pub record_sessions: bool,
    pub record_input: bool,
    pub step_up: Option<StepUp>,
}

impl SshHost {
    pub fn from_settings(
        name: &HostName,
        settings: &SshHostSettings,
        has_host_ca: bool,
    ) -> Result<Self, String> {
        if settings.address.trim().is_empty() {
            return Err(format!("pgate.ssh.hosts.{name}.address must not be empty"));
        }
        if settings.port == 0 {
            return Err(format!("pgate.ssh.hosts.{name}.port must not be 0"));
        }
        if settings.logins.is_empty() {
            return Err(format!(
                "pgate.ssh.hosts.{name}.logins must declare at least one OS login"
            ));
        }
        let pinned = match settings.host_key.as_deref() {
            Some(src) => {
                let raw = read_openssh_line(src, &format!("pgate.ssh.hosts.{name}.host_key"))?;
                let pk = PublicKey::from_openssh(raw.trim())
                    .map_err(|e| format!("pgate.ssh.hosts.{name}.host_key: {e}"))?;
                Some(pk)
            }
            None => None,
        };
        let principals = if settings.host_principals.is_empty() {
            vec![settings.address.clone(), name.to_string()]
        } else {
            settings.host_principals.clone()
        };
        let verify = match (pinned, has_host_ca) {
            (Some(pk), true) => TargetHostVerify::PinnedOrHostCa {
                pinned: pk,
                principals,
            },
            (Some(pk), false) => TargetHostVerify::Pinned(pk),
            (None, true) => TargetHostVerify::HostCa { principals },
            (None, false) => {
                return Err(format!(
                    "pgate.ssh.hosts.{name}: set `host_key` or configure `pgate.ssh.host_ca.pub_key` \
                     (strict host key verification is required)"
                ));
            }
        };
        let port_forwarding = settings
            .port_forwarding
            .allowed_targets
            .iter()
            .map(|t| PortForwardTarget::parse(t))
            .collect::<Result<Vec<_>, _>>()?;

        Ok(Self {
            name: name.clone(),
            address: settings.address.clone(),
            port: settings.port,
            verify,
            logins: settings.logins.iter().cloned().collect(),
            port_forwarding,
            connect_timeout: Duration::from_secs(settings.connect_timeout_secs.max(1)),
            record_sessions: settings.record_sessions,
            record_input: settings.record_input,
            step_up: StepUp::new(settings.require_acr.clone(), settings.max_auth_age_secs),
        })
    }

    pub fn allows_port_forward(&self, target_host: &str, target_port: u16) -> bool {
        self.port_forwarding
            .iter()
            .any(|rule| rule.matches(target_host, target_port))
    }

    pub fn port_forwarding_specs(&self) -> Vec<String> {
        self.port_forwarding.iter().map(|r| r.raw.clone()).collect()
    }
}

/// Read-only catalog of configured SSH target hosts.
#[derive(Clone, Default, Debug)]
pub struct SshCatalog {
    hosts: Arc<BTreeMap<HostName, Arc<SshHost>>>,
}

impl SshCatalog {
    pub fn load(settings: &PgateSettings, ca: &SshCa) -> Result<Self, String> {
        if !settings.ssh.enabled {
            return Ok(Self::default());
        }
        let has_host_ca = ca.get().is_some_and(|c| c.host_ca.is_some());
        let mut hosts = BTreeMap::new();
        for (name, host_cfg) in &settings.ssh.hosts {
            let host = SshHost::from_settings(name, host_cfg, has_host_ca)?;
            hosts.insert(name.clone(), Arc::new(host));
        }
        Ok(Self {
            hosts: Arc::new(hosts),
        })
    }

    pub fn get(&self, name: &str) -> Option<&Arc<SshHost>> {
        self.hosts.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Arc<SshHost>> {
        self.hosts.values()
    }
}

#[producer]
pub async fn load_ssh_catalog(
    settings: PgateSettings,
    ca: SshCa,
) -> Result<SshCatalog, BootError> {
    SshCatalog::load(&settings, &ca).map_err(BootError::from)
}
