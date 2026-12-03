//! `pgate login`, `pgate status`, `pgate logout`, `pgate db ls`.

mod login;
mod step_up;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub use self::login::{LoginOptions, login};
pub use self::step_up::{before_connect, step_up};

use pgate_common::api::DatabaseAccess;

use crate::callback::Callback;
use crate::error::{Result, fail};
use crate::http::Http;
use crate::oidc::{self, Demand, Pkce, Provider, Tokens};
use crate::session::{self, Credentials};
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
    fail("not logged in: run `pgate login --server <url>`")
}

pub fn status(profile: Option<String>) -> Result<()> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let profile = profile.ok_or_else(not_logged_in)?;
    let identity = &profile.identity;

    println!("Profile:      {}", dir.name);
    println!("Server:       {}", profile.server);
    println!("User:         {}", identity.username);
    println!("Subject:      {}", identity.sub);
    println!(
        "Groups:       {}",
        if identity.groups.is_empty() {
            "(none)".to_owned()
        } else {
            identity.groups.join(", ")
        }
    );
    println!(
        "Admin:        {}",
        if identity.is_admin { "yes" } else { "no" }
    );

    let others: Vec<String> = home
        .profiles()
        .into_iter()
        .filter(|name| *name != dir.name)
        .collect();
    let now = unix_secs(SystemTime::now());
    let expired = profile.not_after <= now;
    if expired {
        println!(
            "Certificate:  EXPIRED {} ago (serial {})",
            human_duration(now - profile.not_after),
            profile.serial
        );
    } else {
        println!(
            "Certificate:  valid for {} (until {}, serial {})",
            human_duration(profile.not_after - now),
            utc(profile.not_after),
            profile.serial
        );
    }
    if !others.is_empty() {
        println!("Other profiles: {}", others.join(", "));
    }
    if expired {
        return Err(fail("your certificate has expired: run `pgate login`"));
    }
    Ok(())
}

pub fn logout(profile: Option<String>) -> Result<()> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let Some(profile) = profile else {
        // Nothing usable, but a half-written directory may remain.
        dir.delete(None)?;
        return Err(not_logged_in());
    };

    // End the session at the identity provider first: once the local token is
    // gone nobody can revoke it any more.
    let revoked = match (
        dir.load_refresh_token(profile.token_store),
        &profile.revocation_endpoint,
    ) {
        (Some(token), Some(endpoint)) => {
            oidc::revoke(&Http::new(), endpoint, &profile.client_id, &token)
        }
        (None, _) => Ok(()),
        (Some(_), None) => Err(fail("the identity provider has no revocation endpoint")),
    };

    dir.delete(Some(profile.token_store))?;
    if home.current().as_deref() == Some(dir.name.as_str()) {
        home.clear_current();
    }
    println!(
        "Logged out of {}: key, certificate and token removed.",
        profile.server
    );
    if let Err(e) = revoked {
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

/// `pgate db ls`: what the policy of the server grants, asked to the server
/// with a fresh access token. The groups of the local certificate may be up
/// to its lifetime old; the answer is not.
pub fn db_ls(profile: Option<String>) -> Result<()> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;
    let http = Http::new();
    let token = session::access_token(&http, &dir, &mut profile)?;
    let databases = session::databases(&http, &profile.server, &token)?;
    print!(
        "{}",
        databases_table(&databases, unix_secs(SystemTime::now()))
    );
    Ok(())
}

/// The roles held, the ones held for a time saying how long is left; and,
/// when the policy has any, the roles `pgate request create` may ask for.
fn databases_table(databases: &[DatabaseAccess], now: u64) -> String {
    if databases.is_empty() {
        return "No database is open to you.\n".to_owned();
    }
    let rows: Vec<[String; 3]> = databases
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
                or_dash(held.collect()),
                or_dash(asked.collect()),
            ]
        })
        .collect();
    // The third column only where the policy lets something be asked for.
    let columns = match databases.iter().any(|db| !db.requestable.is_empty()) {
        true => 3,
        false => 2,
    };
    let header = ["DATABASE", "ROLES", "ON REQUEST"].map(str::to_owned);
    let lines: Vec<&[String; 3]> = std::iter::once(&header).chain(&rows).collect();
    let width = |column: usize| {
        let cells = lines.iter().map(|line| line[column].chars().count());
        cells.max().unwrap_or_default()
    };
    let widths = [width(0), width(1)];
    let mut table = String::new();
    for line in lines {
        for (column, cell) in line.iter().take(columns).enumerate() {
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
