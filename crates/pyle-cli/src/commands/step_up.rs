//! `pyle login --step-up <database>`: the authentication a database asks
//! for beyond a session, a level (`require_acr`) or a recent login
//! (`max_auth_age_secs`). Also what `pyle db connect` runs by itself.

use std::io::IsTerminal;

use pyle_common::authentication::Unmet;
use pyle_common::{Acr, Authentication, DatabaseName, StepUp};

use super::login::{fresh_login, login_target, print_logged_in};
use super::*;

/// What to ask the identity provider so that `asked` is met: the levels the
/// database accepts, and a login made now when it wants a recent one.
fn demand(asked: &StepUp) -> Demand {
    Demand {
        acr_values: (!asked.acr().is_empty()).then(|| asked.acr().join(" ")),
        max_age: asked.max_age_secs().map(|_| 0),
    }
}

/// Why `authentication` does not open `database`, for the person.
fn unmet(database: &DatabaseName, asked: &StepUp, unmet: &Unmet) -> String {
    match unmet {
        Unmet::Acr { presented } => format!(
            "database `{database}` asks for the authentication level (acr) {}; yours is {}",
            asked.acr().join(" or "),
            presented.as_ref().map_or("not stated", Acr::as_str)
        ),
        Unmet::Age { age_secs } => format!(
            "database `{database}` asks for a login at most {} old; yours is {}",
            asked
                .max_age_secs()
                .map_or_else(String::new, |max| human_duration(max.get())),
            age_secs.map_or_else(
                || "of an unknown age".to_owned(),
                |age| human_duration(age) + " old"
            )
        ),
    }
}

/// What `database` asks, as the server says it to somebody who may use it.
fn asked_by(
    http: &Http,
    server: &str,
    access_token: &str,
    database: &DatabaseName,
) -> Result<Option<StepUp>> {
    let databases = session::databases(http, server, access_token)?;
    let found = databases.into_iter().find(|entry| entry.name == *database);
    let entry = found.ok_or_else(|| {
        fail_as(
            ErrorKind::Denied,
            format!("`{database}` is not a database open to you: see `pyle db ls`"),
        )
    })?;
    Ok(entry.step_up)
}

/// Through the identity provider for what `asked` wants, then the proof
/// that the new certificate has it: a realm without a flow for the level
/// gives back the same one.
fn authenticate_for(
    http: &Http,
    dir: &ProfileDir,
    profile: Profile,
    options: &LoginOptions,
    database: &DatabaseName,
    asked: &StepUp,
) -> Result<Profile> {
    let server = profile.server.clone();
    let (profile, _) = fresh_login(http, dir, server, Some(profile), options, &demand(asked))?;
    check(database, asked, &profile.identity.authentication).map_err(|reason| {
        fail_as(
            ErrorKind::StepUp,
            format!(
                "you are logged in, but {reason}: the identity provider did not authenticate you \
             as asked{}. Ask the administrators of pyle whether the realm has a flow for it",
                if options.device {
                    " (try without --device)"
                } else {
                    ""
                }
            ),
        )
    })?;
    Ok(profile)
}

/// What `authentication` lacks of what `database` asks, said for the person.
pub(crate) fn check(
    database: &DatabaseName,
    asked: &StepUp,
    authentication: &Authentication,
) -> std::result::Result<(), String> {
    let now = unix_secs(SystemTime::now());
    let checked = asked.check(authentication, now);
    checked.map_err(|reason| unmet(database, asked, &reason))
}

/// `pyle login --step-up <database>`.
pub fn step_up(options: LoginOptions, database: DatabaseName) -> Result<()> {
    let home = Home::locate()?;
    let http = Http::new();
    let (dir, server) = login_target(&home, &options)?;
    let existing = dir.load()?.filter(|profile| profile.server == server);

    // Asking the server takes a session: the one there is, else a login.
    let live = existing.clone().and_then(|mut profile| {
        let token = session::access_token(&http, &dir, &mut profile).ok()?;
        Some((profile, token))
    });
    let (profile, token, fresh) = match live {
        Some((profile, token)) => (profile, token, false),
        None => {
            let demand = Demand::default();
            let (profile, token) = fresh_login(&http, &dir, server, existing, &options, &demand)?;
            (profile, token, true)
        }
    };
    home.set_current(&dir.name)?;

    let Some(asked) = asked_by(&http, &profile.server, token.expose(), &database)? else {
        eprintln!("Database {database} asks for nothing more than a login.");
        return print_logged_in(&profile);
    };
    // A level is held or not; a recent login is what this command is run
    // for, so only the one made a moment ago is recent enough.
    let recent = fresh || asked.max_age_secs().is_none();
    if recent && check(&database, &asked, &profile.identity.authentication).is_ok() {
        eprintln!("Your login already has what database {database} asks for.");
        return print_logged_in(&profile);
    }
    let profile = authenticate_for(&http, &dir, profile, &options, &database, &asked)?;
    eprintln!("Your login now has what database {database} asks for.");
    print_logged_in(&profile)
}

/// Before `pyle db connect` hands the terminal to psql: when the database
/// asks more than the current login has, goes through the identity provider
/// instead of letting the connection be refused. Only with somebody at the
/// terminal, and only when the server can be asked: otherwise the refusal of
/// `pyled` says what to run.
pub fn before_connect(profile: Option<String>, database: &DatabaseName) -> Result<()> {
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Ok(());
    }
    let home = Home::locate()?;
    let (dir, Some(mut profile)) = selected_profile(&home, profile)? else {
        return Ok(());
    };
    let http = Http::new();
    let Ok(token) = session::access_token(&http, &dir, &mut profile) else {
        return Ok(());
    };
    let Ok(Some(asked)) = asked_by(&http, &profile.server, token.expose(), database) else {
        return Ok(());
    };
    let Err(reason) = check(database, &asked, &profile.identity.authentication) else {
        return Ok(());
    };
    eprintln!("{reason}: logging you in again (the same as `pyle login --step-up {database}`).");
    let options = LoginOptions {
        server: None,
        profile: Some(dir.name.clone()),
        device: false,
        no_browser: false,
        force: true,
        timeout: Duration::from_secs(300),
        project: None,
    };
    authenticate_for(&http, &dir, profile, &options, database, &asked).map(drop)
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::*;

    fn asked(acr: &[&str], max_age: u64) -> StepUp {
        let acr = acr.iter().map(|&acr| Acr::of(acr)).collect();
        StepUp::new(acr, NonZeroU64::new(max_age)).unwrap()
    }

    #[test]
    fn the_identity_provider_is_asked_for_the_levels_accepted_and_a_login_now() {
        assert_eq!(
            demand(&asked(&["2", "gold"], 600)),
            Demand {
                acr_values: Some("2 gold".into()),
                max_age: Some(0),
            }
        );
        let level_only = demand(&asked(&["2"], 0));
        assert_eq!(level_only.max_age, None);
        let age_only = demand(&asked(&[], 600));
        assert_eq!((age_only.acr_values, age_only.max_age), (None, Some(0)));
    }

    #[test]
    fn what_is_missing_is_said_with_what_was_asked() {
        let demo = DatabaseName::of("demo");
        let now = unix_secs(SystemTime::now());
        let logged_in = |acr: &str, ago: u64| Authentication {
            acr: Some(Acr::of(acr)),
            at: Some(now - ago),
        };
        let both = asked(&["2", "gold"], 600);
        assert_eq!(check(&demo, &both, &logged_in("2", 30)), Ok(()));
        assert_eq!(
            check(&demo, &both, &logged_in("1", 30)).unwrap_err(),
            "database `demo` asks for the authentication level (acr) 2 or gold; yours is 1"
        );
        assert_eq!(
            check(&demo, &both, &logged_in("3", 7200)).unwrap_err(),
            "database `demo` asks for a login at most 10m old; yours is 2h 00m old"
        );
        assert_eq!(
            check(&demo, &both, &Authentication::unknown()).unwrap_err(),
            "database `demo` asks for the authentication level (acr) 2 or gold; yours is not stated"
        );
    }
}
