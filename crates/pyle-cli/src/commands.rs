//! `pyle login`, `pyle status`, `pyle logout`, `pyle db ls`.

pub(crate) mod json;
mod login;
mod project;
mod status;
mod step_up;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(crate) use self::login::normalize_server;
pub use self::login::{LoginOptions, login};
pub use self::status::status;
pub(crate) use self::step_up::check as unmet_step_up;
pub use self::step_up::{before_connect, step_up};

use pyle_common::api::DatabaseAccess;

use crate::callback::Callback;
use crate::error::{ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::oidc::{self, Demand, Pkce, Provider, Tokens};
use crate::output::{self, Format, Render};
use crate::session;
use crate::store::{
    Home, Profile, ProfileDir, TokenStore, TokenStorePreference, is_valid_profile_name,
    profile_name_for,
};

/// The profile a command works on: `--profile`, else the current one.
pub(crate) fn selected_profile(
    home: &Home,
    name: Option<String>,
) -> Result<(ProfileDir, Option<Profile>)> {
    let name = match name {
        Some(name) if !is_valid_profile_name(&name) => {
            return Err(fail(format!("invalid profile name `{name}`")));
        }
        Some(name) => name,
        None => home.current().ok_or_else(not_logged_in)?,
    };
    let dir = home.profile(&name);
    let profile = dir.load()?;
    Ok((dir, profile))
}

pub(crate) fn not_logged_in() -> crate::error::CliError {
    fail_as(ErrorKind::NotLoggedIn, "not logged in").with_hint("run `pyle login --server <url>`")
}

pub fn logout(profile: Option<String>) -> Result<()> {
    let home = Home::locate()?;
    let (dir, _) = selected_profile(&home, profile)?;
    let result = pyle_client::logout_profile(&home, &dir.name)?.ok_or_else(not_logged_in)?;
    println!(
        "Logged out of {}: key, certificate and token removed.",
        result.server
    );
    if let Some(e) = result.revocation_error {
        eprintln!(
            "warning: the session could not be revoked at the identity provider ({e}); \
             it ends on its own when it expires"
        );
    }
    Ok(())
}

pub(crate) fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// `7h 59m`, `12m`, `45s`.
pub(crate) fn human_duration(secs: u64) -> String {
    let (days, hours, minutes) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes:02}m")
    } else if minutes > 0 {
        format!("{minutes}m")
    } else {
        format!("{secs}s")
    }
}

fn utc(unix: u64) -> String {
    match i64::try_from(unix)
        .ok()
        .and_then(|secs| time::OffsetDateTime::from_unix_timestamp(secs).ok())
    {
        Some(date) => format!(
            "{:04}-{:02}-{:02} {:02}:{:02} UTC",
            date.year(),
            u8::from(date.month()),
            date.day(),
            date.hour(),
            date.minute()
        ),
        None => unix.to_string(),
    }
}

/// `pyle db ls`: what the policy of the server grants, asked to the server
/// with a fresh access token. The groups of the local certificate may be up
/// to its lifetime old; the answer is not.
pub fn db_ls(profile: Option<String>, format: Format) -> Result<()> {
    let databases = databases(profile)?;
    let now = unix_secs(SystemTime::now());
    output::emit(&Databases { databases, now }, format);
    Ok(())
}

/// What the policy opens to the login of `profile`, asked to the server.
pub(crate) fn databases(profile: Option<String>) -> Result<Vec<DatabaseAccess>> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;
    let http = Http::new();
    let token = session::access_token(&http, &dir, &mut profile)?;
    let access = session::databases(&http, &profile.server, token.expose())?;
    let _guard = dir.lock()?;
    if dir
        .load()?
        .is_some_and(|p| p.generation == profile.generation)
    {
        profile.databases = access.clone();
        dir.save(&profile)?;
    }
    Ok(access)
}

/// What `pyle db ls` prints.
struct Databases {
    databases: Vec<DatabaseAccess>,
    now: u64,
}

impl Render for Databases {
    fn human(&self) -> String {
        databases_table(&self.databases, self.now)
    }

    fn json(&self) -> impl serde::Serialize {
        json::databases(&self.databases)
    }
}

/// The roles held, the ones held for a time saying how long is left; and,
/// when the policy has any, the roles `pyle request create` may ask for.
fn databases_table(databases: &[DatabaseAccess], now: u64) -> String {
    if databases.is_empty() {
        return "No database is open to you.\n".to_owned();
    }
    let multi = databases
        .iter()
        .any(|db| db.engine != pyle_common::Engine::Postgres);
    let rows: Vec<[String; 4]> = databases
        .iter()
        .map(|database| {
            let held = database.roles.iter().map(|role| {
                match database.temporary.iter().find(|held| held.role == *role) {
                    Some(held) => {
                        let left = human_duration(held.expires_at.saturating_sub(now));
                        format!("{role} ({left} left)")
                    }
                    None => role.to_string(),
                }
            });
            let asked = database.requestable.iter().map(|asked| {
                let longest = human_duration(asked.max_ttl_secs.get());
                format!("{} ({longest} at most)", asked.role)
            });
            let or_dash = |cells: Vec<String>| match cells.is_empty() {
                true => "-".to_owned(),
                false => cells.join(", "),
            };
            [
                database.name.to_string(),
                database.engine.display_name().into(),
                or_dash(held.collect()),
                or_dash(asked.collect()),
            ]
        })
        .collect();
    // The third column only where the policy lets something be asked for.
    let columns = match databases.iter().any(|db| !db.requestable.is_empty()) {
        true => 4,
        false => 3,
    };
    let header = ["DATABASE", "ENGINE", "ROLES", "ON REQUEST"].map(str::to_owned);
    let lines: Vec<&[String; 4]> = std::iter::once(&header).chain(&rows).collect();
    let width = |column: usize| {
        let cells = lines.iter().map(|line| line[column].chars().count());
        cells.max().unwrap_or_default()
    };
    let widths = [width(0), width(1), width(2)];
    let mut table = String::new();
    for line in lines {
        for (column, cell) in line.iter().take(columns).enumerate() {
            if column == 1 && !multi {
                continue;
            }
            if column + 1 == columns {
                table.push_str(cell);
            } else {
                let width = widths[column];
                table.push_str(&format!("{cell:width$}  "));
            }
        }
        table.push('\n');
    }
    table
}

#[cfg(test)]
mod tests;

/// Describe only the caller's visible grants. Hidden and absent targets are indistinguishable.
pub fn explain(
    profile: Option<String>,
    database: pyle_common::DatabaseName,
    role: Option<pyle_common::RoleName>,
    format: Format,
) -> Result<()> {
    #[derive(serde::Serialize)]
    struct Explanation<'a> {
        database: &'a pyle_common::DatabaseName,
        role: Option<&'a pyle_common::RoleName>,
        status: &'static str,
        access: Option<&'a DatabaseAccess>,
    }
    let visible = databases(profile)?
        .into_iter()
        .find(|db| db.name == database);
    let status = match (&visible, &role) {
        (None, _) => "not_visible",
        (Some(db), Some(r)) if db.roles.contains(r) => "held",
        (Some(db), Some(r)) if db.requestable.iter().any(|entry| &entry.role == r) => "requestable",
        (Some(_), Some(_)) => "not_granted",
        (Some(_), None) => "visible",
    };
    output::show(
        format,
        || {
            let mut text = format!("{database}: {status}\n");
            if let Some(db) = &visible {
                for held in &db.roles {
                    text.push_str(&format!("  held: {held}\n"));
                }
                for request in &db.requestable {
                    text.push_str(&format!(
                        "  requestable: {} (up to {}s)\n",
                        request.role, request.max_ttl_secs
                    ));
                }
                if db.step_up.is_some() {
                    text.push_str(&format!(
                        "  additional login requirements: pyle login --step-up {database}\n"
                    ));
                }
            }
            text
        },
        || Explanation {
            database: &database,
            role: role.as_ref(),
            status,
            access: visible.as_ref(),
        },
    );
    Ok(())
}
