//! Before `pgate run` starts the command: is every database of the run open
//! to this login, under the role asked for? Looked up in one answer of
//! `GET /api/v1/databases`, so that a command is never started with half of
//! its databases.

use pgate_common::api::DatabaseAccess;
use pgate_common::{DatabaseName, RoleName, StepUp};

use super::plan::Opened;

/// What keeps a database closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The policy does not give the database, or the role.
    Denied,
    /// The database asks for a stronger or more recent login.
    StepUp,
}

/// One database of the run that would refuse the connection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Closed {
    pub why: Why,
    /// For the person: what is refused and what to run about it.
    pub message: String,
}

/// The databases of `opened` that would refuse, in their order; empty when
/// the command can start. `unmet` says what the login lacks of what a
/// database asks, as `pgate login --step-up` does.
pub fn closed(
    opened: &[Opened],
    databases: &[DatabaseAccess],
    unmet: impl Fn(&DatabaseName, &StepUp) -> Result<(), String>,
) -> Vec<Closed> {
    let one = |opened: &Opened| {
        let database = &opened.database;
        let denied = |message: String| Closed {
            why: Why::Denied,
            message,
        };
        let Some(access) = databases.iter().find(|access| access.name == *database) else {
            return Some(denied(format!(
                "`{database}` is not a database open to you: see `pgate db ls`"
            )));
        };
        if let Some(refusal) = role(access, opened.role.as_ref()) {
            return Some(denied(refusal));
        }
        let asked = access.step_up.as_ref()?;
        let reason = unmet(database, asked).err()?;
        Some(Closed {
            why: Why::StepUp,
            message: format!("{reason}: run `pgate login --step-up {database}`"),
        })
    };
    opened.iter().filter_map(one).collect()
}

/// Why `asked` cannot be used on the database of `access`, if it cannot.
fn role(access: &DatabaseAccess, asked: Option<&RoleName>) -> Option<String> {
    let database = &access.name;
    let request = |role: &dyn std::fmt::Display| {
        format!(
            "`pgate request create --database {database} --role {role} --reason <why> --ttl <how long>`"
        )
    };
    let on_request = |role: &RoleName| access.requestable.iter().any(|open| open.role == *role);
    match asked {
        Some(role) if access.roles.contains(role) => None,
        Some(role) if on_request(role) => Some(format!(
            "role `{role}` on `{database}` is given on request: ask for it with {}",
            request(role)
        )),
        Some(role) => {
            let held: Vec<&str> = access.roles.iter().map(RoleName::as_str).collect();
            Some(format!(
                "role `{role}` on `{database}` is not open to you ({})",
                match held.is_empty() {
                    true => "you hold none there".to_owned(),
                    false => format!("yours: {}", held.join(", ")),
                }
            ))
        }
        // The server picks the role: there must be one to pick.
        None if !access.roles.is_empty() => None,
        None => {
            let asked: Vec<&str> = access.requestable.iter().map(|r| r.role.as_str()).collect();
            Some(format!(
                "you hold no role on `{database}`: ask for one ({}) with {}",
                asked.join(", "),
                request(&"<role>")
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use pgate_common::access::RequestableRole;
    use pgate_common::{Acr, RoleName};

    use super::*;
    use crate::project::EnvName;

    fn opened(database: &str, role: Option<&str>) -> Opened {
        Opened {
            label: database.to_owned(),
            database: DatabaseName::of(database),
            role: role.map(RoleName::of),
            env: EnvName::database_url(),
            default: false,
        }
    }

    fn access(name: &str, roles: &[&str], requestable: &[&str]) -> DatabaseAccess {
        DatabaseAccess {
            engine: pgate_common::Engine::Postgres,
            protocols: vec![pgate_common::Protocol::Postgres],
            read_only_roles: vec![],
            name: DatabaseName::of(name),
            roles: roles.iter().map(|&role| RoleName::of(role)).collect(),
            temporary: Vec::new(),
            requestable: requestable
                .iter()
                .map(|&role| RequestableRole {
                    role: RoleName::of(role),
                    max_ttl_secs: NonZeroU64::new(3600).unwrap(),
                })
                .collect(),
            step_up: None,
        }
    }

    fn met(_: &DatabaseName, _: &StepUp) -> Result<(), String> {
        Ok(())
    }

    #[test]
    fn databases_that_are_open_let_the_command_start() {
        let databases = [
            access("app", &["app_ro", "app_rw"], &[]),
            access("warehouse", &["analyst"], &[]),
        ];
        let run = [opened("app", Some("app_rw")), opened("warehouse", None)];
        assert_eq!(closed(&run, &databases, met), []);
    }

    #[test]
    fn each_closed_database_says_what_to_run() {
        let databases = [
            access("app", &["app_ro"], &["app_rw"]),
            access("vault", &[], &["vault_ro"]),
        ];
        let run = [
            opened("app", Some("app_rw")),
            opened("app", Some("app_admin")),
            opened("vault", None),
            opened("elsewhere", None),
            opened("app", None),
        ];
        let messages: Vec<String> = closed(&run, &databases, met)
            .into_iter()
            .map(|closed| {
                assert_eq!(closed.why, Why::Denied);
                closed.message
            })
            .collect();
        assert_eq!(
            messages,
            [
                "role `app_rw` on `app` is given on request: ask for it with \
                 `pgate request create --database app --role app_rw --reason <why> --ttl <how long>`",
                "role `app_admin` on `app` is not open to you (yours: app_ro)",
                "you hold no role on `vault`: ask for one (vault_ro) with \
                 `pgate request create --database vault --role <role> --reason <why> --ttl <how long>`",
                "`elsewhere` is not a database open to you: see `pgate db ls`",
            ]
        );
    }

    #[test]
    fn a_database_that_asks_for_more_than_the_login_has_names_the_step_up() {
        let mut vault = access("vault", &["vault_ro"], &[]);
        vault.step_up = Some(StepUp::new(vec![Acr::of("2")], None).unwrap());
        let unmet = |database: &DatabaseName, _: &StepUp| {
            Err(format!("database `{database}` asks for the level 2"))
        };
        let run = [opened("vault", None)];
        assert_eq!(
            closed(&run, std::slice::from_ref(&vault), unmet),
            [Closed {
                why: Why::StepUp,
                message: "database `vault` asks for the level 2: \
                          run `pgate login --step-up vault`"
                    .to_owned(),
            }]
        );
        assert_eq!(closed(&run, &[vault], met), []);
    }
}
