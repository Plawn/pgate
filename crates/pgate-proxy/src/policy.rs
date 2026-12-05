//! Who may connect where: Keycloak groups → (database, PostgreSQL role).
//!
//! Deny by default. A connection is allowed when one rule names a group the
//! user belongs to, the database asked for, and the role asked for. The same
//! [`Policy::authorize`] answers on both ports: the PostgreSQL port asks it
//! with the identity of the certificate, the control API with the identity
//! of the token.
//!
//! A role can also be held for a time: `requestable` says which roles the
//! members of a group may ask for and who answers; an approved request that
//! has not expired counts as a rule for its requester ([`Grants`]).
//!
//! Rules come from `pgate.policy.rules` and, when `pgate.policy.file` is
//! set, from that file too. The file is read again on `SIGHUP`
//! ([`Policy::reload`]); a file that does not validate changes nothing.
//! Sessions already open are not looked at again.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use pgate_common::api::{AccessRequest, RequestableRole, TemporaryRole};
use pgate_common::{DatabaseName, GroupName, Identity, RequestId, RoleName};
use r2e::prelude::*;
use r2e::rt::CancelToken;
use serde::Deserialize;

use crate::access_requests::Grants;
use crate::config::{PgateSettings, PolicyRule, PolicySettings, RequestableRule};
use crate::pg::upstream::{Targets, UpstreamAuth};

/// Database name → the roles `pgated` can log in as there. What rules are
/// validated against.
type Catalog = BTreeMap<DatabaseName, BTreeSet<RoleName>>;

#[derive(Clone, Default)]
pub struct Policy {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    catalog: Catalog,
    /// `pgate.policy.rules` and `.requestable`: fixed for the life of the
    /// process.
    inline: Rules,
    /// `pgate.policy.file`: read again on reload.
    file: Option<PathBuf>,
    rules: RwLock<Arc<Rules>>,
    /// The approved requests in force.
    grants: Grants,
}

/// What is in force: who holds what, and who may ask for what.
#[derive(Clone, Default)]
pub struct Rules {
    pub rules: Vec<PolicyRule>,
    pub requestable: Vec<RequestableRule>,
}

/// The content of `pgate.policy.file`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    rules: Vec<PolicyRule>,
    #[serde(default)]
    requestable: Vec<RequestableRule>,
}

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read the policy file {path}: {error}")]
    Read { path: String, error: String },
    #[error("invalid policy: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// The answer to "may this identity use this role on this database?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(Grant),
    Deny(Denial),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The database the rule is about, as `pgate.databases` names it.
    pub database: DatabaseName,
    /// The PostgreSQL role to log in as on the target.
    pub role: RoleName,
    /// The group whose rule allowed it: the "why" of the audit trail. For a
    /// role held on request, the group that let its holder ask.
    pub group: GroupName,
    /// Every group of the identity that authorizes this role on this database
    /// under the policy snapshot that allowed the session.
    pub granted_by: Vec<GroupName>,
    /// The approved request the role is held by, when no rule gives it.
    pub request: Option<Temporary>,
    /// No role was asked for: this is the only one the identity may use.
    pub defaulted: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    /// The roles the identity may use on that database, if any. Safe to show
    /// to that identity, and to nobody else.
    pub usable_roles: Vec<RoleName>,
}

/// An approved request, and when the access it gives ends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Temporary {
    pub id: RequestId,
    /// Unix seconds.
    pub expires_at: u64,
}

/// One database an identity may reach, with the roles it may use there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Access {
    pub database: DatabaseName,
    /// Everything usable now, the roles held for a time included.
    pub roles: Vec<RoleName>,
    /// Those of `roles` an approved request gives, with their end.
    pub temporary: Vec<TemporaryRole>,
    /// What the identity does not hold and may ask for.
    pub requestable: Vec<RequestableRole>,
}

impl Access {
    /// A database with these roles held by rule, and nothing else.
    pub fn held(database: DatabaseName, roles: Vec<RoleName>) -> Self {
        Self {
            database,
            roles,
            temporary: Vec::new(),
            requestable: Vec::new(),
        }
    }
}

impl Policy {
    /// The policy of the configuration: inline rules plus the policy file,
    /// which is read here. Nothing is held on request.
    pub fn load(settings: &PolicySettings, targets: &Targets) -> Result<Self, PolicyError> {
        Self::load_with(settings, targets, Grants::default())
    }

    /// The same, with the accesses `grants` knows to be approved.
    pub fn load_with(
        settings: &PolicySettings,
        targets: &Targets,
        grants: Grants,
    ) -> Result<Self, PolicyError> {
        let policy = Self {
            inner: Arc::new(Inner {
                catalog: catalog(targets),
                inline: Rules {
                    rules: settings.rules.clone(),
                    requestable: settings.requestable.clone(),
                },
                file: settings.file.as_deref().map(PathBuf::from),
                rules: RwLock::default(),
                grants,
            }),
        };
        policy.reload()?;
        Ok(policy)
    }

    /// A policy made of `rules` alone, with no file behind it.
    pub fn new(rules: Vec<PolicyRule>, targets: &Targets) -> Result<Self, PolicyError> {
        let settings = PolicySettings {
            rules,
            ..PolicySettings::default()
        };
        Self::load(&settings, targets)
    }

    /// Reads the policy file again and swaps the rules in, all or nothing.
    /// Returns how many rules are now in force.
    pub fn reload(&self) -> Result<usize, PolicyError> {
        let mut rules = self.inner.inline.clone();
        if let Some(path) = &self.inner.file {
            let read = |error: String| PolicyError::Read {
                path: path.display().to_string(),
                error,
            };
            let text = std::fs::read_to_string(path).map_err(|e| read(e.to_string()))?;
            let file: PolicyFile = serde_yaml::from_str(&text).map_err(|e| read(e.to_string()))?;
            rules.rules.extend(file.rules);
            rules.requestable.extend(file.requestable);
        }
        validate(&rules, &self.inner.catalog)?;
        let count = rules.rules.len() + rules.requestable.len();
        *self
            .inner
            .rules
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::new(rules);
        Ok(count)
    }

    pub(crate) fn rules(&self) -> Arc<Rules> {
        self.inner
            .rules
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The approved requests this policy counts as rules.
    pub fn grants(&self) -> &Grants {
        &self.inner.grants
    }
}

mod boot;
mod decide;
mod requests;
mod validate;

pub use self::boot::{LoadPolicy, load_policy, reload_on_sighup};
pub use self::requests::Askable;
use self::validate::{catalog, validate};

#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod tests;
