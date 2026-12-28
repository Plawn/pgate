//! Offline checks and gateway startup share the same rule invariants.
use crate::{GroupName, Rules, ssh};
use pyle_common::{DatabaseName, HostName};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Target<'a> {
    Database(&'a DatabaseName),
    Host(&'a HostName),
}

/// Standing and requestable rules have independent uniqueness constraints.
/// A requestable rule also needs at least one approver.
#[derive(Default)]
struct Checks<'a> {
    seen: HashSet<(&'a GroupName, Target<'a>, bool)>,
    problems: Vec<String>,
}

impl<'a> Checks<'a> {
    fn check(
        &mut self,
        group: &'a GroupName,
        target: Target<'a>,
        missing: bool,
        approvers: Option<&[GroupName]>,
    ) {
        let requestable = approvers.is_some();
        let duplicate = !self.seen.insert((group, target, requestable));
        let no_approvers = approvers.is_some_and(|groups| groups.is_empty());
        if !duplicate && !missing && !no_approvers {
            return;
        }
        let (resource, name, right, prefix) = match target {
            Target::Host(host) => ("host", host.as_str(), "login", "SSH "),
            Target::Database(db) => ("database", db.as_str(), "role", ""),
        };
        let qualifier = if requestable { "requestable " } else { "" };
        let what = format!("{prefix}{qualifier}rule");
        let location = format!("on {resource} \"{name}\"");
        if duplicate {
            self.problems
                .push(format!("group \"{group}\" has two {what}s {location}"));
        }
        if missing {
            let verb = if requestable { "names" } else { "grants" };
            self.problems.push(format!(
                "the {what} of group \"{group}\" {location} {verb} no {right}"
            ));
        }
        if no_approvers {
            self.problems.push(format!(
                "the {what} of group \"{group}\" {location} has no approvers"
            ));
        }
    }
}

impl Rules {
    pub fn problems(&self) -> Vec<String> {
        let mut checks = Checks::default();
        for r in &self.rules {
            checks.check(
                &r.group,
                Target::Database(&r.database),
                r.roles.is_empty(),
                None,
            );
        }
        for r in &self.requestable {
            checks.check(
                &r.group,
                Target::Database(&r.database),
                r.roles.is_empty(),
                Some(&r.approvers),
            );
        }
        checks.problems
    }
}

impl ssh::Rules {
    pub fn problems(&self) -> Vec<String> {
        let mut checks = Checks::default();
        for r in &self.ssh_rules {
            checks.check(&r.group, Target::Host(&r.host), r.logins.is_empty(), None);
        }
        for r in &self.ssh_requestable {
            checks.check(
                &r.group,
                Target::Host(&r.host),
                r.logins.is_empty(),
                Some(&r.approvers),
            );
        }
        checks.problems
    }
}
