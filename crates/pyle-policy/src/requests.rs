//! What the policy says of access requests: who may ask for what, and who
//! may answer.

use crate::{RequestableRule, Rules, asking};
use pyle_common::api::AccessRequest;
use pyle_common::{GroupName, Identity};

/// What lets an identity ask for a role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Askable {
    /// The groups of the identity whose rule names the role.
    pub groups: Vec<GroupName>,
    /// The longest access any of those rules allows.
    pub max_ttl_secs: std::num::NonZeroU64,
}

impl Rules {
    pub(crate) fn asking_for<'a>(
        &'a self,
        identity: &'a Identity,
        database: &'a str,
        role: &'a str,
    ) -> impl Iterator<Item = &'a RequestableRule> {
        asking(self, identity, database)
            .filter(move |r| r.roles.iter().any(|candidate| candidate == role))
    }

    /// Whether `identity` may ask for `role` on `database`, and for how long
    /// at most. `None`: no `requestable` rule of its groups names that role.
    pub fn askable(&self, identity: &Identity, database: &str, role: &str) -> Option<Askable> {
        let mut groups = Vec::new();
        let max_ttl_secs = self
            .asking_for(identity, database, role)
            .map(|rule| {
                groups.push(rule.group.clone());
                rule.max_ttl_secs
            })
            .max()?;
        Some(Askable {
            groups,
            max_ttl_secs,
        })
    }

    /// Whether `approver` may answer `request`: it belongs to an approver
    /// group of a rule that still allows what was asked. Who asked is not
    /// looked at here: nobody answers their own request, whatever the rules.
    pub fn may_decide(&self, approver: &Identity, request: &AccessRequest) -> bool {
        self.requestable
            .iter()
            .filter(|rule| rule.database == request.database)
            .filter(|rule| request.groups.contains(&rule.group))
            .filter(|rule| rule.roles.contains(&request.role))
            .filter(|rule| request.ttl_secs <= rule.max_ttl_secs)
            .any(|rule| rule.approvers.iter().any(|group| approver.in_group(group)))
    }

    /// Whether `identity` answers requests at all.
    pub fn is_approver(&self, identity: &Identity) -> bool {
        self.requestable
            .iter()
            .any(|rule| rule.approvers.iter().any(|group| identity.in_group(group)))
    }
}
