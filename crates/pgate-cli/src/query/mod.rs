//! `pgate db query` and `pgate db schema`: SQL without a PostgreSQL client,
//! for a script or an agent. The session goes through the tunnel of `pgate
//! db proxy`, in memory, and announces `pgate-cli/query` or
//! `pgate-cli/schema` as its `application_name`.

mod cell;
mod decode;
mod render;
mod schema;
mod session;
mod time;

#[cfg(test)]
mod tests;

use std::future::Future;

use pgate_common::api::DatabaseAccess;
use pgate_common::{DatabaseName, RoleName};

use self::render::{Described, Queried};
pub use self::schema::TableFilter;
pub use self::session::{Limits, Mode, Session};
use crate::commands::{not_logged_in, selected_profile};
use crate::db;
use crate::error::{ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::output::{self, Format};
use crate::session as login;
use crate::store::Home;
use crate::tunnel::{ApplicationName, Tunnel};

/// The database and the role, as `Context::target` chose them.
pub struct Target {
    pub profile: Option<String>,
    pub database: DatabaseName,
    pub role: Option<RoleName>,
}

/// `pgate db query`: one statement, its rows in a table or a document.
pub fn query(target: Target, sql: &str, limits: Limits, format: Format) -> Result<()> {
    let (tunnel, role, database) = tunnel(target, "query")?;
    let answer = block_on(async {
        let mut session = Session::open(tunnel).await?;
        session.query(sql, &limits).await
    })?;
    let queried = Queried {
        database,
        role,
        limits,
        answer,
    };
    output::emit(&queried, format);
    Ok(())
}

/// `pgate db schema`: the tables and views, or one of them.
pub fn schema(target: Target, table: Option<&str>, format: Format) -> Result<()> {
    let (tunnel, role, database) = tunnel(target, "schema")?;
    let table = table.map(TableFilter::new);
    let schemas = block_on(async {
        let mut session = Session::open(tunnel).await?;
        session.schema(table.as_ref()).await
    })?;
    if let (Some(table), true) = (&table, schemas.is_empty()) {
        return Err(fail(format!(
            "no table or view `{}` in database {database}",
            table.name
        )));
    }
    let described = Described {
        database,
        role,
        schemas,
    };
    output::emit(&described, format);
    Ok(())
}

/// The tunnel to the database, as the role asked for, else the one
/// [`default_role`] picks.
fn tunnel(
    target: Target,
    command: &'static str,
) -> Result<(Tunnel, Option<RoleName>, DatabaseName)> {
    let Target {
        profile,
        database,
        role,
    } = target;
    // The certificate is looked at first: an expired one says so.
    let mut access = db::access(profile.clone(), database.clone(), role.clone())?;
    let role = match role {
        Some(role) => Some(role),
        None => {
            let role = default_role(profile, &database)?;
            if let Some(role) = &role {
                access.user = role.to_string();
            }
            role
        }
    };
    let tunnel = Tunnel {
        dir: access.dir,
        host: access.endpoint.host,
        port: access.endpoint.port,
        database: access.database.into_string(),
        user: access.user,
        application: ApplicationName::cli(command),
    };
    Ok((tunnel, role, database))
}

fn default_role(profile: Option<String>, database: &DatabaseName) -> Result<Option<RoleName>> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;
    let http = Http::new();
    let token = login::access_token(&http, &dir, &mut profile)?;
    let databases = login::databases(&http, &profile.server, &token)?;
    pick_role(&databases, database)
}

/// The role of a query no role was given for: the only one; else the one
/// that reads, a role held for good before one held for a time. None when
/// the database is not open to the caller: pgated says why.
fn pick_role(databases: &[DatabaseAccess], database: &DatabaseName) -> Result<Option<RoleName>> {
    let Some(access) = databases.iter().find(|access| access.name == *database) else {
        return Ok(None);
    };
    if let [only] = access.roles.as_slice() {
        return Ok(Some(only.clone()));
    }
    let temporary = |role: &RoleName| access.temporary.iter().any(|held| held.role == *role);
    let reading: Vec<&RoleName> = access.roles.iter().filter(|role| reads(role)).collect();
    let lasting: Vec<&RoleName> = reading
        .iter()
        .copied()
        .filter(|role| !temporary(role))
        .collect();
    match (lasting.as_slice(), reading.as_slice()) {
        ([role], _) | ([], [role]) => Ok(Some((*role).clone())),
        _ if access.roles.is_empty() => Ok(None),
        _ => {
            let roles: Vec<&str> = access.roles.iter().map(RoleName::as_str).collect();
            Err(fail_as(
                ErrorKind::Usage,
                format!(
                    "you have several roles on {database} ({}) and pgate picks one alone only \
                     when it is your only role, or your only role whose name says it reads \
                     (a word ro, read, readonly, reader or readers, split on _ - .): \
                     say which one with --role, PGATE_ROLE or the project file",
                    roles.join(", ")
                ),
            ))
        }
    }
}

/// A role whose name says it reads: `demo_ro`, `app-read`, `readonly`.
fn reads(role: &RoleName) -> bool {
    let name = role.as_str().to_ascii_lowercase();
    name.split(['_', '-', '.'])
        .any(|word| matches!(word, "ro" | "read" | "readonly" | "reader" | "readers"))
}

fn block_on<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(format!("cannot start the session: {e}")))?
        .block_on(future)
}
