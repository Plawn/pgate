//! The one place the rules are matched, for the PostgreSQL port and for the
//! API alike.

use super::*;

/// A role an identity may take on a database, and why.
struct Usable {
    database: DatabaseName,
    role: RoleName,
    group: GroupName,
    request: Option<Temporary>,
}

/// One consistent view for both discovery and authorization.
#[derive(Debug)]
pub struct Evaluation<'a> {
    pub rules: &'a Rules,
    pub grants: &'a [ActiveGrant],
    pub now: u64,
}

impl Evaluation<'_> {
    /// May `identity` open a session on `database` as `requested`?
    ///
    /// A client that has no role in mind sends its own username: it then gets
    /// the role it may use on that database, provided there is exactly one.
    pub fn authorize(&self, identity: &Identity, database: &str, requested: &str) -> Decision {
        if let Some(scope) = &identity.delegation
            && !scope.matches(database, requested)
        {
            return Decision::Deny(Denial {
                usable_roles: Vec::new(),
            });
        }
        let rules = self.rules;
        let mut usable = self.usable(identity, database);
        let found = match usable.iter().position(|usable| usable.role == requested) {
            Some(found) => Some((found, false)),
            None => (identity.username == requested && usable.len() == 1).then_some((0, true)),
        };
        match found {
            Some((found, defaulted)) => {
                let usable = usable.swap_remove(found);
                let granted_by = granting_groups(
                    rules,
                    identity,
                    database,
                    &usable.role,
                    usable.request.is_some(),
                );
                Decision::Allow(Grant {
                    database: usable.database,
                    role: usable.role,
                    group: usable.group,
                    granted_by,
                    request: usable.request,
                    defaulted,
                })
            }
            None => Decision::Deny(Denial {
                usable_roles: usable.into_iter().map(|usable| usable.role).collect(),
            }),
        }
    }

    /// Review one specific role. A protocol login can fall back to the
    /// only available role when given the username. That fallback never
    /// counts as evidence that the explicitly reviewed role is held.
    pub fn explain_role(&self, identity: &Identity, database: &str, role: &str) -> Guidance<Grant> {
        if let Decision::Allow(grant) = self.authorize(identity, database, role)
            && grant.role == role
        {
            return Guidance::Allow(grant);
        }
        Guidance::unavailable(
            self.rules
                .asking_for(identity, database, role)
                .map(|r| r.max_ttl_secs),
        )
    }

    /// Everything `identity` may reach or ask for, sorted by database name.
    pub fn accesses(&self, identity: &Identity) -> Vec<Access> {
        let rules = self.rules;
        let databases: BTreeSet<&DatabaseName> = rules
            .rules
            .iter()
            .map(|rule| &rule.database)
            .chain(rules.requestable.iter().map(|rule| &rule.database))
            .collect();
        databases
            .into_iter()
            .filter_map(|database| {
                let usable = self.usable(identity, database);
                let mut requestable: Vec<RequestableRole> = Vec::new();
                for rule in asking(rules, identity, database) {
                    for role in &rule.roles {
                        if usable.iter().any(|usable| usable.role == *role) {
                            continue;
                        }
                        match requestable.iter_mut().find(|known| known.role == *role) {
                            Some(known) => {
                                known.max_ttl_secs = known.max_ttl_secs.max(rule.max_ttl_secs)
                            }
                            None => requestable.push(RequestableRole {
                                role: role.clone(),
                                max_ttl_secs: rule.max_ttl_secs,
                            }),
                        }
                    }
                }
                let temporary = usable
                    .iter()
                    .filter_map(|usable| {
                        Some(TemporaryRole {
                            role: usable.role.clone(),
                            expires_at: usable.request.as_ref()?.expires_at,
                        })
                    })
                    .collect();
                (!usable.is_empty() || !requestable.is_empty()).then(|| Access {
                    database: database.clone(),
                    roles: usable.into_iter().map(|usable| usable.role).collect(),
                    temporary,
                    requestable,
                })
            })
            .collect()
    }

    /// Whether a rule gives `role` on `database` to `identity`, without any
    /// request.
    pub fn holds(&self, identity: &Identity, database: &str, role: &str) -> bool {
        self.rules.holds(identity, database, role)
    }

    /// The roles `identity` may take on `database`, once each: the ones of
    /// the rules in rule order, then the ones held by an approved request.
    ///
    /// A request only counts while a `requestable` rule of a group the
    /// identity is still in covers its role: leaving the group, or the rule
    /// leaving the policy, ends the access like any other.
    fn usable(&self, identity: &Identity, database: &str) -> Vec<Usable> {
        let mut usable: Vec<Usable> = Vec::new();
        for rule in self.rules.standing(identity, database) {
            for role in &rule.roles {
                if !usable.iter().any(|known| known.role == *role) {
                    usable.push(Usable {
                        database: rule.database.clone(),
                        role: role.clone(),
                        group: rule.group.clone(),
                        request: None,
                    });
                }
            }
        }
        if let Some(scope) = &identity.delegation {
            usable.retain(|entry| scope.matches(&entry.database, &entry.role));
            return usable;
        }
        // The one that lasts longest comes first.
        for grant in self
            .grants
            .iter()
            .filter(|g| g.sub == identity.sub && g.database == database && g.expires_at > self.now)
        {
            if usable.iter().any(|known| known.role == grant.role) {
                continue;
            }
            let covered = self
                .rules
                .asking_for(identity, database, &grant.role)
                .next();
            if let Some(rule) = covered {
                usable.push(Usable {
                    database: grant.database.clone(),
                    role: grant.role.clone(),
                    group: rule.group.clone(),
                    request: Some(Temporary {
                        id: grant.id.clone(),
                        expires_at: grant.expires_at,
                    }),
                });
            }
        }
        usable
    }
}

impl Rules {
    fn standing<'a>(
        &'a self,
        identity: &'a Identity,
        database: &'a str,
    ) -> impl Iterator<Item = &'a PolicyRule> {
        self.rules
            .iter()
            .filter(move |r| r.database == database && identity.in_group(&r.group))
    }

    /// Check only permanent rights. No grant store or clock is involved.
    pub fn holds(&self, identity: &Identity, database: &str, role: &str) -> bool {
        identity
            .delegation
            .as_ref()
            .is_none_or(|scope| scope.matches(database, role))
            && self
                .standing(identity, database)
                .any(|rule| rule.roles.iter().any(|r| r == role))
    }
}

/// Every group of `identity` that grants `role` on `database` under `rules`:
/// what a session opened as that role stands on. For a role held on request,
/// the groups that let the identity ask for it.
fn granting_groups(
    rules: &Rules,
    identity: &Identity,
    database: &str,
    role: &str,
    temporary: bool,
) -> Vec<GroupName> {
    if !temporary {
        rules
            .standing(identity, database)
            .filter(|rule| rule.roles.iter().any(|granted| granted == role))
            .map(|rule| rule.group.clone())
            .collect()
    } else {
        rules
            .asking_for(identity, database, role)
            .map(|rule| rule.group.clone())
            .collect()
    }
}

/// The `requestable` rules of `database` that speak of a group of `identity`.
pub fn asking<'a>(
    rules: &'a Rules,
    identity: &'a Identity,
    database: &'a str,
) -> impl Iterator<Item = &'a RequestableRule> {
    rules.requestable.iter().filter(move |rule| {
        identity.delegation.is_none() && rule.database == database && identity.in_group(&rule.group)
    })
}
