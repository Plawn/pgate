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
//! Rules come from `pyle.policy.rules` and, when `pyle.policy.file` is
//! set, from that file too. The file is read again on `SIGHUP`
//! ([`Policy::reload`]); a file that does not validate changes nothing.
//! Sessions already open are not looked at again.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, PoisonError, RwLock};

use pyle_common::api::AccessRequest;
use pyle_common::{DatabaseName, GroupName, Identity, RoleName};
use r2e::prelude::*;
use r2e::rt::CancelToken;

use crate::access_requests::Grants;
use crate::config::{PolicyRule, PolicySettings, PyleSettings, RequestableRule};
use crate::pg::upstream::{Targets, UpstreamAuth};

/// Database name → the roles `pyled` can log in as there. What rules are
/// validated against.
type Catalog = BTreeMap<DatabaseName, BTreeSet<RoleName>>;

#[derive(Clone, Default)]
pub struct Policy {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    catalog: Catalog,
    /// `pyle.policy.rules` and `.requestable`: fixed for the life of the
    /// process.
    inline: Rules,
    observe: Option<Rules>,
    /// `pyle.policy.file`: read again on reload.
    file: Option<PathBuf>,
    rules: RwLock<Arc<Rules>>,
    /// The approved requests in force.
    grants: Grants,
}

/// What is in force: who holds what, and who may ask for what.
pub use pyle_policy::{Access, Decision, Denial, Grant, Rules, Temporary};

#[derive(Debug, thiserror::Error)]
pub enum PolicyError {
    #[error("cannot read the policy file {path}: {error}")]
    Read { path: String, error: String },
    #[error("invalid policy: {}", .0.join("; "))]
    Invalid(Vec<String>),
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
        let catalog = catalog(targets);
        if let Some(candidate) = &settings.observe {
            validate(candidate, &catalog)?;
        }
        let policy = Self {
            inner: Arc::new(Inner {
                catalog,
                observe: settings.observe.clone(),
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
            let file: Rules = serde_yaml::from_str(&text).map_err(|e| read(e.to_string()))?;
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
use pyle_common::RequestId;
#[cfg(test)]
mod request_tests;
#[cfg(test)]
mod tests;
