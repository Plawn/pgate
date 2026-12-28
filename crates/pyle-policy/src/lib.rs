#![deny(missing_debug_implementations)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::print_stdout, clippy::print_stderr)
)]
//! In-memory access decisions. Callers supply the rules, grants and time.
use pyle_common::api::{RequestableRole, TemporaryRole};
use pyle_common::{DatabaseName, GroupName, Identity, RequestId, RoleName, Sub};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::num::NonZeroU64;

mod database;
mod requests;
mod serde_rules;
pub mod ssh;
mod validation;

pub use database::{Evaluation, asking};
pub use requests::Askable;
pub use serde_rules::{deserialize_requestable, deserialize_rules};

#[derive(Clone, Default, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    #[serde(deserialize_with = "deserialize_rules")]
    pub rules: Vec<PolicyRule>,
    #[serde(deserialize_with = "deserialize_requestable")]
    pub requestable: Vec<RequestableRule>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PolicyRule {
    /// Keycloak group path, e.g. `/data/analysts`.
    pub group: GroupName,
    /// Key of `pyle.databases`.
    pub database: DatabaseName,
    /// Postgres roles members of the group may use on that database.
    pub roles: Vec<RoleName>,
}

/// A role nobody of the group holds, and anybody of the group may ask for.
#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RequestableRule {
    /// Keycloak group whose members may ask.
    pub group: GroupName,
    /// Key of `pyle.databases`.
    pub database: DatabaseName,
    /// Postgres roles a member may ask for on that database.
    pub roles: Vec<RoleName>,
    /// Keycloak groups whose members answer the requests; never their own.
    pub approvers: Vec<GroupName>,
    /// The longest access a request may ask for. Never zero.
    pub max_ttl_secs: NonZeroU64,
}
/// An approved request that has not expired: `sub` may use `role` on
/// `database` until `expires_at`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveGrant {
    pub id: RequestId,
    pub sub: Sub,
    pub database: DatabaseName,
    pub role: RoleName,
    pub expires_at: u64,
}

/// The answer to "may this identity use this role on this database?".
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    Allow(Grant),
    Deny(Denial),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    /// The database the rule is about, as `pyle.databases` names it.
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

/// Explain an explicit role or login. Only Allow carries the authority to
/// start a session. A request still needs an independent approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Guidance<G> {
    Allow(G),
    Request { max_ttl_secs: NonZeroU64 },
    Deny,
}

impl<G> Guidance<G> {
    fn unavailable(lifetimes: impl Iterator<Item = NonZeroU64>) -> Self {
        match lifetimes.max() {
            Some(max_ttl_secs) => Self::Request { max_ttl_secs },
            None => Self::Deny,
        }
    }
}
