//! `pyle.databases`: the targets.

use std::collections::BTreeMap;

use std::num::NonZeroU64;

use pyle_common::{Acr, RoleName};
use serde::Deserialize;

use super::{KeyExchange, UpstreamAuthMethod, unset};

/// One target database.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct DatabaseSettings {
    /// An authenticated private PostgreSQL route. Never falls back to direct.
    #[serde(default)]
    pub worker: Option<crate::pg::upstream::worker::Route>,
    #[serde(default)]
    pub strict_audit: Option<crate::pg::strict::Settings>,
    #[serde(default)]
    pub operations: BTreeMap<RoleName, crate::pg::operation::Operation>,
    #[serde(default = "postgres")]
    pub engine: pyle_common::Engine,
    /// An additional ClickHouse Native endpoint. SQL inspection is unavailable on this wire.
    #[serde(default)]
    pub native_port: Option<u16>,
    pub host: String,
    #[serde(default)]
    pub port: u16,
    /// Database name on the target; defaults to the map key.
    pub dbname: Option<String>,
    #[serde(default)]
    pub tls: UpstreamTls,
    /// CA bundle (PEM) the target's certificate must chain to.
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub tls_ca: Option<String>,
    /// Hostname or IP to verify the target's TLS certificate against (and send
    /// as SNI when a DNS name), instead of `host`. Useful when the endpoint
    /// address is not in the certificate's SAN (e.g. a managed read replica).
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub tls_server_name: Option<String>,
    /// The key exchange with the target: `prefer-pq`, `require-pq` or
    /// `classical`. `require-pq` needs `tls: verify-full`.
    #[serde(default)]
    pub tls_key_exchange: KeyExchange,
    /// How `pyled` logs in to the target.
    #[serde(default = "auto_auth")]
    pub auth: UpstreamAuthMethod,
    /// AWS region of the instance, for `auth: rds-iam`. Left out: the region
    /// of the environment `pyled` runs in (`AWS_REGION`…).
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
    /// of `pyle.recording`: the statements, when, for how long and how
    /// they ended. Never a result, never the value of a bound parameter.
    #[serde(default)]
    pub record_sessions: bool,
    /// The authentication levels (`acr` of the token) a session on this
    /// database needs: one, or the list of those accepted. A level that is a
    /// number is also met by a higher one. Left out: any.
    #[serde(default, deserialize_with = "levels")]
    pub require_acr: Vec<Acr>,
    /// The person must have authenticated at most this many seconds before
    /// they connect, whatever the age of their certificate. Left out: any.
    #[serde(default)]
    pub max_auth_age_secs: Option<NonZeroU64>,
}

/// `require_acr: 2`, `require_acr: gold` or `require_acr: [gold, platinum]`.
fn levels<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Acr>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Level {
        Number(u64),
        Name(String),
    }
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Levels {
        One(Level),
        Several(Vec<Level>),
    }
    let levels = match Levels::deserialize(deserializer)? {
        Levels::One(level) => vec![level],
        Levels::Several(levels) if levels.is_empty() => {
            return Err(serde::de::Error::custom(
                "require_acr is an empty list: name a level, or leave it out",
            ));
        }
        Levels::Several(levels) => levels,
    };
    // Read as text first: an untagged enum would hide why a name is refused.
    let acr = |level| {
        let text = match level {
            Level::Name(name) => name,
            Level::Number(level) => level.to_string(),
        };
        Acr::new(text).map_err(serde::de::Error::custom)
    };
    levels.into_iter().map(acr).collect()
}

impl DatabaseSettings {
    /// A target reached without TLS and with no role yet. For a database on
    /// the same host, and for tests.
    pub fn plaintext(host: &str, port: u16) -> Self {
        Self {
            native_port: None,
            worker: None,
            strict_audit: None,
            operations: BTreeMap::new(),
            engine: postgres(),
            host: host.to_owned(),
            port,
            dbname: None,
            tls: UpstreamTls::Disable,
            tls_ca: None,
            tls_server_name: None,
            tls_key_exchange: KeyExchange::default(),
            auth: UpstreamAuthMethod::Scram,
            aws_region: None,
            roles: BTreeMap::new(),
            connect_timeout_secs: default_connect_timeout_secs(),
            log_queries: false,
            log_queries_max_bytes: default_log_queries_max_bytes(),
            record_sessions: false,
            require_acr: Vec::new(),
            max_auth_age_secs: None,
        }
    }
}

fn postgres() -> pyle_common::Engine {
    pyle_common::Engine::Postgres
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

#[derive(Deserialize, Clone, Debug, Default)]
#[serde(default, deny_unknown_fields)]
pub struct RoleSettings {
    pub read_only: bool,
    /// Password of the role on the target. Use a `${VAR}` placeholder.
    #[serde(deserialize_with = "unset::secret")]
    pub password: Option<secrecy::SecretString>,
}

fn auto_auth() -> UpstreamAuthMethod {
    UpstreamAuthMethod::Auto
}
