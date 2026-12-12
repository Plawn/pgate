//! `pgate.listener`: the PostgreSQL port.

use std::time::Duration;

use serde::Deserialize;

use super::{KeyExchange, unset};

/// The PostgreSQL port.
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct ListenerSettings {
    /// `host:port` the PostgreSQL port binds to.
    #[serde(default)]
    pub listen: String,
    /// Path or inline PEM of the server certificate presented to clients (PEM
    /// chain, leaf first). Required: the port only speaks TLS.
    pub tls_cert: Option<String>,
    /// Path or inline PEM of its private key.
    pub tls_key: Option<String>,
    /// Path or inline PEM of the CA bundle `tls_cert` chains to, handed to
    /// clients by `GET /api/v1/proxy` so they can verify the port. Leave unset
    /// when the certificate comes from a CA client machines already trust.
    #[serde(deserialize_with = "unset::when_empty")]
    pub tls_ca: Option<String>,
    /// The key exchange of the port: `prefer-pq`, `require-pq` or
    /// `classical`.
    pub tls_key_exchange: KeyExchange,
    /// Host clients reach the PostgreSQL port at, when it is not the host of
    /// the control API (another DNS name, a TCP load balancer).
    #[serde(deserialize_with = "unset::when_empty")]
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
            tls_key_exchange: KeyExchange::default(),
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

// Hand-written: `tls_key` (and certificates) may hold inline PEM material.
impl std::fmt::Debug for ListenerSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ListenerSettings")
            .field("listen", &self.listen)
            .field(
                "tls_cert",
                &self.tls_cert.as_deref().map(crate::pem_source::describe),
            )
            .field(
                "tls_key",
                &self.tls_key.as_deref().map(crate::pem_source::describe),
            )
            .field(
                "tls_ca",
                &self.tls_ca.as_deref().map(crate::pem_source::describe),
            )
            .field("tls_key_exchange", &self.tls_key_exchange)
            .field("public_host", &self.public_host)
            .field("public_port", &self.public_port)
            .field("proxy_protocol", &self.proxy_protocol)
            .field("max_sessions", &self.max_sessions)
            .field("handshake_timeout_secs", &self.handshake_timeout_secs)
            .field("drain_timeout_secs", &self.drain_timeout_secs)
            .field("shutdown_timeout_secs", &self.shutdown_timeout_secs)
            .finish()
    }
}

use pgate_common::Protocol;
use std::collections::{BTreeMap, BTreeSet};

impl super::PgateSettings {
    pub fn ports(&self) -> Result<BTreeMap<Protocol, ListenerSettings>, String> {
        let mut ports = self.listeners.clone();
        let mut needed: BTreeSet<_> = self
            .databases
            .values()
            .map(|d| d.engine.default_protocol())
            .collect();
        if self.databases.values().any(|d| d.native_port.is_some()) {
            needed.insert(Protocol::ClickhouseNative);
        }
        if needed.contains(&Protocol::Postgres) || ports.is_empty() {
            ports
                .entry(Protocol::Postgres)
                .or_insert_with(|| self.listener.clone());
        }
        for protocol in needed {
            if !ports.contains_key(&protocol) {
                return Err(format!("missing listener for {protocol:?}"));
            }
        }
        let base = ports
            .get(&Protocol::Postgres)
            .unwrap_or(&self.listener)
            .clone();
        let mut seen = BTreeSet::new();
        for (protocol, l) in &mut ports {
            let port = match protocol {
                Protocol::Postgres => 6432,
                Protocol::Mysql => 6306,
                Protocol::ClickhouseHttp => 8443,
                Protocol::ClickhouseNative => 9440,
                _ => return Err(format!("unsupported listener {protocol:?}")),
            };
            if l.listen.is_empty() {
                l.listen = format!("0.0.0.0:{port}")
            }
            if !l.listen.ends_with(":0") && !seen.insert(l.listen.clone()) {
                return Err(format!("duplicated listen address {}", l.listen));
            }
            if l.tls_cert.is_none() && l.tls_key.is_none() {
                l.tls_cert = base.tls_cert.clone();
                l.tls_key = base.tls_key.clone();
                if l.tls_ca.is_none() {
                    l.tls_ca = base.tls_ca.clone()
                }
            }
        }
        Ok(ports)
    }
}
