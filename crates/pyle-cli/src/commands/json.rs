//! CLI v1 keeps empty arrays and null fields even when the API omits them.
use std::num::NonZeroU64;

use pyle_common::api::{DatabaseAccess, RequestableRole, TemporaryRole};
use pyle_common::devices::DeviceBinding;
use pyle_common::{Acr, DatabaseName, Engine, GroupName, Protocol, RoleName, Sub, Username};
use serde::Serialize;

use super::Profile;
use crate::resolve::{Chosen, Context, Source};

impl Serialize for Source {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "lowercase")]
        enum Origin {
            Option,
            Variable { name: &'static str },
            File { path: String },
            Profile,
        }
        match self {
            Source::Option => Origin::Option,
            Source::Variable(name) => Origin::Variable { name },
            Source::File(path) => Origin::File {
                path: path.display().to_string(),
            },
            Source::Profile => Origin::Profile,
        }
        .serialize(serializer)
    }
}

#[derive(Serialize)]
pub(crate) struct Databases<'a> {
    databases: Vec<Database<'a>>,
}

#[derive(Serialize)]
struct Database<'a> {
    name: &'a DatabaseName,
    engine: Engine,
    protocols: &'a [Protocol],
    roles: &'a [RoleName],
    temporary: &'a [TemporaryRole],
    requestable: &'a [RequestableRole],
    step_up: Option<Requirements<'a>>,
}

#[derive(Serialize)]
struct Requirements<'a> {
    acr: &'a [Acr],
    max_auth_age_secs: Option<NonZeroU64>,
}

pub(crate) fn databases(databases: &[DatabaseAccess]) -> Databases<'_> {
    Databases {
        databases: databases
            .iter()
            .map(|db| Database {
                name: &db.name,
                engine: db.engine,
                protocols: &db.protocols,
                roles: &db.roles,
                temporary: &db.temporary,
                requestable: &db.requestable,
                step_up: db.step_up.as_ref().map(|step| Requirements {
                    acr: step.acr(),
                    max_auth_age_secs: step.max_age_secs(),
                }),
            })
            .collect(),
    }
}

#[derive(Serialize)]
struct Status<'a> {
    profile: &'a Chosen<String>,
    server: &'a str,
    user: &'a Username,
    sub: &'a Sub,
    groups: &'a [GroupName],
    admin: bool,
    certificate: Certificate<'a>,
    other_profiles: &'a [String],
    database: Option<Chosen<DatabaseName>>,
    role: Option<Chosen<RoleName>>,
    project: Option<Project<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    device: Option<&'a DeviceBinding>,
}

#[derive(Serialize)]
struct Certificate<'a> {
    serial: &'a str,
    not_after: u64,
    expires_in_secs: u64,
    expired: bool,
}

pub(super) fn status<'a>(
    context: &'a Context,
    profile: &'a Chosen<String>,
    saved: &'a Profile,
    other_profiles: &'a [String],
    now: u64,
) -> impl Serialize + 'a {
    let identity = &saved.identity;
    let (database, role) = match context.target(None, None) {
        Ok(target) => (Some(target.database), target.role),
        Err(_) => (None, None),
    };
    Status {
        profile,
        server: &saved.server,
        user: &identity.username,
        sub: &identity.sub,
        groups: &identity.groups,
        admin: identity.is_admin,
        certificate: Certificate {
            serial: &saved.serial,
            not_after: saved.not_after,
            expires_in_secs: saved.not_after.saturating_sub(now),
            expired: saved.not_after <= now,
        },
        other_profiles,
        database,
        role,
        project: project(context),
        device: identity.device.as_ref(),
    }
}

#[derive(Serialize)]
struct Project<'a> {
    file: String,
    used: bool,
    server: String,
    databases: Vec<Entry<'a>>,
}

#[derive(Serialize)]
struct Entry<'a> {
    alias: &'a str,
    database: &'a DatabaseName,
    role: Option<&'a RoleName>,
    variable: String,
    default: bool,
}

fn project(context: &Context) -> Option<Project<'_>> {
    let found = context.found()?;
    Some(Project {
        file: found.path().display().to_string(),
        used: context.project().is_some(),
        server: found.server(),
        databases: found
            .databases()
            .iter()
            .map(|entry| Entry {
                alias: entry.alias.as_str(),
                database: &entry.database,
                role: entry.role.as_ref(),
                variable: entry.env.to_string(),
                default: entry == found.default(),
            })
            .collect(),
    })
}
