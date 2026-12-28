//! `pyle.instances`: physical database instances hosting multiple logical databases.

use std::collections::BTreeMap;
use std::num::NonZeroU64;

use pyle_common::{Acr, DatabaseName, RoleName};
use serde::{Deserialize, Deserializer};

use super::{
    RoleSettings, UpstreamTls, auto_auth, default_connect_timeout_secs,
    default_log_queries_max_bytes, levels, optional_levels, postgres, roles_map,
};
use crate::config::{KeyExchange, UpstreamAuthMethod, unset};

/// One physical database instance (`pyle.instances.<name>`) hosting one or more
/// logical databases that inherit its connection, auth, observability and role
/// settings.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct InstanceSettings {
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
    #[serde(default)]
    pub tls: UpstreamTls,
    /// CA bundle (PEM) the target's certificate must chain to.
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub tls_ca: Option<String>,
    /// Hostname or IP to verify the target's TLS certificate against.
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub tls_server_name: Option<String>,
    /// Key exchange with the target: `prefer-pq`, `require-pq` or `classical`.
    #[serde(default)]
    pub tls_key_exchange: KeyExchange,
    /// How `pyled` logs in to the target.
    #[serde(default = "auto_auth")]
    pub auth: UpstreamAuthMethod,
    /// AWS region of the instance, for `auth: rds-iam`.
    #[serde(default, deserialize_with = "unset::when_empty")]
    pub aws_region: Option<String>,
    /// Shared roles available on this instance (inherited by logical databases
    /// unless overridden or disabled with `inherit_roles: false`).
    #[serde(default, deserialize_with = "roles_map")]
    pub roles: BTreeMap<RoleName, RoleSettings>,
    /// Default connect timeout inherited by logical databases.
    #[serde(default = "default_connect_timeout_secs")]
    pub connect_timeout_secs: u64,
    /// Default `log_queries` inherited by logical databases.
    #[serde(default)]
    pub log_queries: bool,
    /// Default `log_queries_max_bytes` inherited by logical databases.
    #[serde(default = "default_log_queries_max_bytes")]
    pub log_queries_max_bytes: usize,
    /// Default `record_sessions` inherited by logical databases.
    #[serde(default)]
    pub record_sessions: bool,
    /// Default `require_acr` inherited by logical databases.
    #[serde(default, deserialize_with = "levels")]
    pub require_acr: Vec<Acr>,
    /// Default `max_auth_age_secs` inherited by logical databases.
    #[serde(default)]
    pub max_auth_age_secs: Option<NonZeroU64>,
    /// Logical databases hosted on this instance. Accepts either a list of
    /// names (`[billing, users]`) or a map of per-database overrides.
    #[serde(default)]
    pub databases: InstanceDatabases,
}

/// Logical databases declared inside an [`InstanceSettings`].
#[derive(Clone, Debug, Default)]
pub struct InstanceDatabases(pub BTreeMap<DatabaseName, InstanceDatabaseSettings>);

impl<'de> Deserialize<'de> for InstanceDatabases {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct DatabasesVisitor;

        impl<'de> serde::de::Visitor<'de> for DatabasesVisitor {
            type Value = InstanceDatabases;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a list of database names or a map of database overrides")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                while let Some(name) = seq.next_element::<DatabaseName>()? {
                    if map.contains_key(&name) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate database \"{name}\" in `databases`"
                        )));
                    }
                    map.insert(name, InstanceDatabaseSettings::default());
                }
                Ok(InstanceDatabases(map))
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut access: A,
            ) -> Result<Self::Value, A::Error> {
                let mut map = BTreeMap::new();
                while let Some((name, settings)) =
                    access.next_entry::<DatabaseName, Option<InstanceDatabaseSettings>>()?
                {
                    map.insert(name, settings.unwrap_or_default());
                }
                Ok(InstanceDatabases(map))
            }
        }

        deserializer.deserialize_any(DatabasesVisitor)
    }
}

/// Per-database overrides inside `pyle.instances.<inst>.databases.<db>`.
/// Every optional scalar inherits from the parent instance when omitted.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct InstanceDatabaseSettings {
    /// Database name on the target; defaults to the logical database key.
    #[serde(deserialize_with = "unset::when_empty")]
    pub dbname: Option<String>,
    /// Whether this database inherits `roles` from its parent instance.
    pub inherit_roles: bool,
    /// Additional or overriding roles for this logical database.
    #[serde(deserialize_with = "roles_map")]
    pub roles: BTreeMap<RoleName, RoleSettings>,
    /// Additional or overriding operations for this logical database.
    pub operations: BTreeMap<RoleName, crate::pg::operation::Operation>,
    /// Overrides the parent instance's `strict_audit` when set.
    pub strict_audit: Option<crate::pg::strict::Settings>,
    /// Overrides the parent instance's `connect_timeout_secs` when set.
    pub connect_timeout_secs: Option<u64>,
    /// Overrides the parent instance's `log_queries` when set.
    pub log_queries: Option<bool>,
    /// Overrides the parent instance's `log_queries_max_bytes` when set.
    pub log_queries_max_bytes: Option<usize>,
    /// Overrides the parent instance's `record_sessions` when set.
    pub record_sessions: Option<bool>,
    /// Overrides the parent instance's `require_acr` when set.
    #[serde(deserialize_with = "optional_levels")]
    pub require_acr: Option<Vec<Acr>>,
    /// Overrides the parent instance's `max_auth_age_secs` when set.
    pub max_auth_age_secs: Option<NonZeroU64>,
}

impl Default for InstanceDatabaseSettings {
    fn default() -> Self {
        Self {
            dbname: None,
            inherit_roles: true,
            roles: BTreeMap::new(),
            operations: BTreeMap::new(),
            strict_audit: None,
            connect_timeout_secs: None,
            log_queries: None,
            log_queries_max_bytes: None,
            record_sessions: None,
            require_acr: None,
            max_auth_age_secs: None,
        }
    }
}
