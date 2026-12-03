//! `pgate.databases`: the targets.

use std::collections::BTreeMap;

use pgate_common::RoleName;
use serde::Deserialize;

use super::{UpstreamAuthMethod, unset};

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
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub tls_ca: Option<String>,
    /// How `pgated` logs in to the target.
    #[serde(default)]
    pub auth: UpstreamAuthMethod,
    /// AWS region of the instance, for `auth: rds-iam`. Left out: the region
    /// of the environment `pgated` runs in (`AWS_REGION`…).
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub aws_region: Option<String>,
    /// Postgres roles the proxy may log in as, with their credentials.
    #[serde(default)]
    pub roles: BTreeMap<RoleName, RoleSettings>,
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
    /// Keeps a recording of every session on this database in the archive
    /// of `pgate.recording`: the statements, when, for how long and how
    /// they ended. Never a result, never the value of a bound parameter.
    #[serde(default)]
    pub record_sessions: bool,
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
            aws_region: None,
            roles: BTreeMap::new(),
            connect_timeout_secs: default_connect_timeout_secs(),
            log_queries: false,
            log_queries_max_bytes: default_log_queries_max_bytes(),
            record_sessions: false,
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
    #[serde(deserialize_with = "unset::when_empty")]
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
