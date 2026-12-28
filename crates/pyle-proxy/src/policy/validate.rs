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
    let mut problems = rules.problems();
    let granted = rules
        .rules
        .iter()
        .map(|r| (&r.group, &r.database, &r.roles, "is granted"));
    let requested = rules
        .requestable
        .iter()
        .map(|r| (&r.group, &r.database, &r.roles, "may request"));
    for (group, database, roles, action) in granted.chain(requested) {
        let Some(known) = catalog.get(database) else {
            problems.push(format!(
                "group \"{group}\" {action} database \"{database}\", which is not in pyle.databases"
            ));
            continue;
        };
        for role in roles.iter().filter(|role| !known.contains(*role)) {
            problems.push(format!(
                "group \"{group}\" {action} role \"{role}\", which database \"{database}\" does not declare"
            ));
        }
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::Invalid(problems))
    }
}
