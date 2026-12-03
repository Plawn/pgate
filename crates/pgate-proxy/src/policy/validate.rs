//! What a policy is checked against before it is put in force.

use super::*;

pub(super) fn catalog(targets: &Targets) -> Catalog {
    targets
        .iter()
        .map(|target| {
            let roles = target.roles().cloned().collect();
            (target.name.clone(), roles)
        })
        .collect()
}

/// Every problem at once: an operator fixes a policy in one pass.
pub(super) fn validate(rules: &Rules, catalog: &Catalog) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    let mut seen = HashSet::new();
    for rule in &rules.rules {
        let (group, database) = (&rule.group, &rule.database);
        if !seen.insert((group, database)) {
            problems.push(format!(
                "group \"{group}\" has two rules on database \"{database}\""
            ));
        }
        if rule.roles.is_empty() {
            problems.push(format!(
                "the rule of group \"{group}\" on database \"{database}\" grants no role"
            ));
        }
        let Some(known) = catalog.get(database) else {
            problems.push(format!(
                "group \"{group}\" is granted database \"{database}\", which is not in pgate.databases"
            ));
            continue;
        };
        for role in rule.roles.iter().filter(|role| !known.contains(*role)) {
            problems.push(format!(
                "group \"{group}\" is granted role \"{role}\", which database \"{database}\" does not declare"
            ));
        }
    }
    requestable(&rules.requestable, catalog, &mut problems);
    if problems.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::Invalid(problems))
    }
}

/// The same checks for what can be asked for, plus what only it has: an
/// answer needs somebody to give it.
fn requestable(rules: &[RequestableRule], catalog: &Catalog, problems: &mut Vec<String>) {
    let mut seen = HashSet::new();
    for rule in rules {
        let (group, database) = (&rule.group, &rule.database);
        if !seen.insert((group, database)) {
            problems.push(format!(
                "group \"{group}\" has two requestable rules on database \"{database}\""
            ));
        }
        if rule.roles.is_empty() {
            problems.push(format!(
                "the requestable rule of group \"{group}\" on database \"{database}\" names no role"
            ));
        }
        if rule.approvers.is_empty() {
            problems.push(format!(
                "the requestable rule of group \"{group}\" on database \"{database}\" has no approvers"
            ));
        }
        let Some(known) = catalog.get(database) else {
            problems.push(format!(
                "group \"{group}\" may request database \"{database}\", which is not in pgate.databases"
            ));
            continue;
        };
        for role in rule.roles.iter().filter(|role| !known.contains(*role)) {
            problems.push(format!(
                "group \"{group}\" may request role \"{role}\", which database \"{database}\" does not declare"
            ));
        }
    }
}
