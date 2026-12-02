//! `pgate login`, `pgate status`, `pgate logout`, `pgate db ls`.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use pgate_common::api::DatabaseAccess;

use crate::callback::Callback;
use crate::error::{Result, fail};
use crate::http::Http;
use crate::oidc::{self, Pkce, Provider, Tokens};
use crate::session::{self, Credentials};
use crate::store::{
    Home, Profile, ProfileDir, TokenStore, TokenStorePreference, is_valid_profile_name,
    profile_name_for,
};

pub struct LoginOptions {
    pub server: Option<String>,
    pub profile: Option<String>,
    pub device: bool,
    pub no_browser: bool,
    pub force: bool,
    pub timeout: Duration,
}

pub fn login(options: LoginOptions) -> Result<()> {
    let home = Home::locate()?;
    let http = Http::new();
    let preference = TokenStorePreference::from_env()?;

    let (dir, server) = login_target(&home, &options)?;
    let existing = dir.load()?;

    // A live session only needs a new certificate, not a new login.
    if !options.force
        && let Some(mut profile) = existing.clone().filter(|p| p.server == server)
        && let Ok(access_token) = session::access_token(&http, &dir, &mut profile)
    {
        let credentials = session::request_certificate(&http, &server, &access_token)?;
        store_login(&http, &dir, &mut profile, &credentials)?;
        home.set_current(&dir.name)?;
        eprintln!("Session still valid: certificate renewed.");
        return print_logged_in(&profile);
    }

    let auth = session::auth_config(&http, &server)?;
    let provider = oidc::discover(&http, &auth.issuer)?;
    let tokens = if options.device {
        device_flow(&http, &provider, &auth.client_id)?
    } else {
        browser_flow(&http, &provider, &auth.client_id, &options)?
    };
    let credentials = session::request_certificate(&http, &server, &tokens.access_token)?;

    let token_store = match &tokens.refresh_token {
        Some(token) => dir.save_refresh_token(token, preference)?,
        None => {
            eprintln!(
                "warning: the identity provider gave no refresh token; \
                 commands that call the API will ask you to log in again"
            );
            TokenStore::File
        }
    };
    // The keyring entry of a previous login is not ours to leave behind.
    if let Some(previous) = existing
        && previous.token_store == TokenStore::Keyring
        && token_store == TokenStore::File
    {
        dir.forget_keyring_token();
    }
    let mut profile = Profile {
        server,
        issuer: auth.issuer,
        client_id: auth.client_id,
        token_endpoint: provider.token_endpoint,
        revocation_endpoint: provider.revocation_endpoint,
        identity: credentials.certificate.identity.clone(),
        serial: String::new(),
        not_after: 0,
        token_store,
        pg: None,
    };
    store_login(&http, &dir, &mut profile, &credentials)?;
    home.set_current(&dir.name)?;
    print_logged_in(&profile)
}

/// Which profile and which server a login is for.
fn login_target(home: &Home, options: &LoginOptions) -> Result<(ProfileDir, String)> {
    let named = match &options.profile {
        Some(name) if !is_valid_profile_name(name) => {
            return Err(fail(format!(
                "invalid profile name `{name}`: use letters, digits, `.`, `-` and `_`"
            )));
        }
        other => other.clone(),
    };
    match &options.server {
        Some(server) => {
            let (url, server) = normalize_server(server)?;
            let name = named.unwrap_or_else(|| profile_name_for(&url));
            Ok((home.profile(&name), server))
        }
        // No --server: log in again where this profile already points.
        None => {
            let name = named.or_else(|| home.current()).ok_or_else(|| {
                fail("which server? run `pgate login --server https://pgate.example.com`")
            })?;
            let dir = home.profile(&name);
            let profile = dir.load()?.ok_or_else(|| {
                fail(format!(
                    "profile `{name}` has no server yet: run `pgate login --server <url>`"
                ))
            })?;
            Ok((dir, profile.server))
        }
    }
}

/// Validates the server URL and strips what does not belong to a base URL.
fn normalize_server(server: &str) -> Result<(url::Url, String)> {
    let url =
        url::Url::parse(server).map_err(|e| fail(format!("invalid server URL `{server}`: {e}")))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(fail(format!(
            "invalid server URL `{server}`: expected https://host[:port]"
        )));
    }
    if url.query().is_some() || url.fragment().is_some() || !url.username().is_empty() {
        return Err(fail(format!(
            "invalid server URL `{server}`: no credentials, query or fragment"
        )));
    }
    let base = url.as_str().trim_end_matches('/').to_owned();
    Ok((url, base))
}

fn browser_flow(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    options: &LoginOptions,
) -> Result<Tokens> {
    let callback = Callback::bind()?;
    let redirect_uri = callback.redirect_uri();
    let pkce = Pkce::generate()?;
    let state = oidc::random_token(24)?;
    let url = oidc::authorize_url(provider, client_id, &redirect_uri, &state, &pkce)?;

    if options.no_browser || open::that(&url).is_err() {
        eprintln!("Open this URL in a browser on this machine to log in:\n{url}");
    } else {
        eprintln!("Your browser was opened to log in. If it was not, open:\n{url}");
    }
    let code = callback.wait_for_code(&state, options.timeout)?;
    oidc::exchange_code(http, provider, client_id, &code, &redirect_uri, &pkce)
}

fn device_flow(http: &Http, provider: &Provider, client_id: &str) -> Result<Tokens> {
    oidc::device_login(http, provider, client_id, |prompt| {
        eprintln!(
            "To log in, open {} on any device and enter the code: {}",
            prompt.verification_uri, prompt.user_code
        );
        if let Some(complete) = &prompt.verification_uri_complete {
            eprintln!("Direct link: {complete}");
        }
        eprintln!("Waiting for approval…");
    })
}

fn store_login(
    http: &Http,
    dir: &ProfileDir,
    profile: &mut Profile,
    credentials: &Credentials,
) -> Result<()> {
    let certificate = &credentials.certificate;
    profile.identity = certificate.identity.clone();
    profile.serial = certificate.serial.clone();
    profile.not_after = unix_secs(certificate.not_after);
    dir.save_credentials(
        &credentials.key_pem,
        &credentials.cert_pem,
        &credentials.ca_pem,
    )?;
    dir.save(profile)?;
    // Last: a server that cannot say where its PostgreSQL port is must not
    // cost the user the login they just went through.
    if let Err(error) = session::refresh_pg_endpoint(http, dir, profile) {
        eprintln!("warning: {error}");
    }
    Ok(())
}

fn print_logged_in(profile: &Profile) -> Result<()> {
    let remaining = profile
        .not_after
        .saturating_sub(unix_secs(SystemTime::now()));
    println!(
        "Logged in to {} as {}. Certificate valid for {}.",
        profile.server,
        profile.identity.username,
        human_duration(remaining)
    );
    Ok(())
}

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
    print!("{}", databases_table(&databases));
    Ok(())
}

fn databases_table(databases: &[DatabaseAccess]) -> String {
    if databases.is_empty() {
        return "No database is open to you.\n".to_owned();
    }
    const HEADER: &str = "DATABASE";
    let width = databases
        .iter()
        .map(|database| database.name.chars().count())
        .chain([HEADER.len()])
        .max()
        .unwrap_or(HEADER.len());
    let mut table = format!("{HEADER:width$}  ROLES\n");
    for database in databases {
        table.push_str(&format!(
            "{:width$}  {}\n",
            database.name,
            database.roles.join(", ")
        ));
    }
    table
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations_read_like_a_person_would_say_them() {
        assert_eq!(human_duration(45), "45s");
        assert_eq!(human_duration(12 * 60 + 5), "12m");
        assert_eq!(human_duration(8 * 3600 - 60), "7h 59m");
        assert_eq!(human_duration(3600 + 5 * 60), "1h 05m");
        assert_eq!(human_duration(2 * 86_400 + 3 * 3600), "2d 3h");
        assert_eq!(utc(1_796_246_060), "2026-12-02 21:14 UTC");
    }

    #[test]
    fn server_urls_are_normalized_or_refused() {
        let base = |s: &str| normalize_server(s).map(|(_, base)| base).map_err(|e| e.0);
        assert_eq!(
            base("https://pgate.example.com/").unwrap(),
            "https://pgate.example.com"
        );
        assert_eq!(
            base("http://localhost:8080").unwrap(),
            "http://localhost:8080"
        );
        assert_eq!(
            base("https://example.com/pgate/").unwrap(),
            "https://example.com/pgate"
        );
        for bad in [
            "pgate.example.com",
            "ftp://example.com",
            "https://user:pw@example.com",
            "https://example.com/?x=1",
        ] {
            assert!(base(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn databases_are_listed_in_aligned_columns() {
        let access = |name: &str, roles: &[&str]| DatabaseAccess {
            name: name.into(),
            roles: roles.iter().map(|&role| role.to_owned()).collect(),
        };
        assert_eq!(
            databases_table(&[
                access("demo", &["demo_ro", "demo_rw"]),
                access("analytics-prod", &["reader"]),
            ]),
            "DATABASE        ROLES\n\
             demo            demo_ro, demo_rw\n\
             analytics-prod  reader\n"
        );
        assert_eq!(databases_table(&[]), "No database is open to you.\n");
    }
}
