//! Deserialization helpers expanding multi-database rules (`databases: [...]`)
//! into individual [`PolicyRule`] / [`RequestableRule`] entries.

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use pyle_common::{DatabaseName, GroupName, RoleName};
use serde::{Deserialize, Deserializer};

use crate::{PolicyRule, RequestableRule};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyRule {
    group: GroupName,
    database: Option<DatabaseName>,
    databases: Option<Vec<DatabaseName>>,
    roles: Vec<RoleName>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequestableRule {
    group: GroupName,
    database: Option<DatabaseName>,
    databases: Option<Vec<DatabaseName>>,
    roles: Vec<RoleName>,
    approvers: Vec<GroupName>,
    max_ttl_secs: NonZeroU64,
}

fn resolve_databases<E: serde::de::Error>(
    database: Option<DatabaseName>,
    databases: Option<Vec<DatabaseName>>,
) -> Result<Vec<DatabaseName>, E> {
    match (database, databases) {
        (Some(db), None) => Ok(vec![db]),
        (None, Some(dbs)) => {
            if dbs.is_empty() {
                return Err(E::custom(
                    "`databases` is an empty list: name at least one database",
                ));
            }
            let mut seen = BTreeSet::new();
            for db in &dbs {
                if !seen.insert(db) {
                    return Err(E::custom(format!(
                        "duplicate database \"{db}\" in `databases`"
                    )));
                }
            }
            Ok(dbs)
        }
        (Some(_), Some(_)) => Err(E::custom(
            "a rule cannot set both `database` and `databases`",
        )),
        (None, None) => Err(E::custom("a rule must set `database` or `databases`")),
    }
}

/// Deserializes a list of policy rules, expanding any `databases: [...]` entry
/// into one [`PolicyRule`] per database.
pub fn deserialize_rules<'de, D>(deserializer: D) -> Result<Vec<PolicyRule>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<RawPolicyRule>::deserialize(deserializer)?;
    let mut expanded = Vec::with_capacity(raw.len());
    for entry in raw {
        let dbs = resolve_databases(entry.database, entry.databases)?;
        for database in dbs {
            expanded.push(PolicyRule {
                group: entry.group.clone(),
                database,
                roles: entry.roles.clone(),
            });
        }
    }
    Ok(expanded)
}

/// Deserializes a list of requestable rules, expanding any `databases: [...]`
/// entry into one [`RequestableRule`] per database.
pub fn deserialize_requestable<'de, D>(deserializer: D) -> Result<Vec<RequestableRule>, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = Vec::<RawRequestableRule>::deserialize(deserializer)?;
    let mut expanded = Vec::with_capacity(raw.len());
    for entry in raw {
        let dbs = resolve_databases(entry.database, entry.databases)?;
        for database in dbs {
            expanded.push(RequestableRule {
                group: entry.group.clone(),
                database,
                roles: entry.roles.clone(),
                approvers: entry.approvers.clone(),
                max_ttl_secs: entry.max_ttl_secs,
            });
        }
    }
    Ok(expanded)
}
