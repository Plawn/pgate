//! Which profile, which database and which role a command works on, and
//! what said so. One order for every command: the option of the command
//! line, then the `PYLE_*` variable, then the project file, then the
//! profile of the last login.

use std::fmt;
use std::path::PathBuf;

use pyle_common::{DatabaseName, RoleName};

use crate::error::{ErrorKind, Result, fail_as};
use crate::project::{self, Entry, Project};
use crate::store::Home;

pub const PROFILE_VARIABLE: &str = "PYLE_PROFILE";
pub const DATABASE_VARIABLE: &str = "PYLE_DATABASE";
pub const ROLE_VARIABLE: &str = "PYLE_ROLE";

/// What a value was taken from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    Option,
    Variable(&'static str),
    File(PathBuf),
    /// The profile of the last login.
    Profile,
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Option => f.write_str("option"),
            Self::Variable(name) => write!(f, "variable {name}"),
            Self::File(path) => write!(f, "file {}", path.display()),
            Self::Profile => f.write_str("current profile"),
        }
    }
}

/// A value and where it comes from.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Chosen<T> {
    #[serde(rename = "name")]
    pub value: T,
    pub source: Source,
}

impl<T> Chosen<T> {
    fn new(value: T, source: Source) -> Self {
        Self { value, source }
    }
}

/// The option when it is given, else the variable when it is set.
fn asked(
    option: Option<String>,
    variable: &'static str,
    env: &impl Fn(&str) -> Option<String>,
) -> Option<Chosen<String>> {
    let from_env = || env(variable).filter(|value| !value.is_empty());
    option
        .map(|value| Chosen::new(value, Source::Option))
        .or_else(|| from_env().map(|value| Chosen::new(value, Source::Variable(variable))))
}

/// A profile that holds a login, and the server it is for.
pub struct Login {
    pub profile: String,
    pub server: String,
}

/// The project names a server no profile is logged in to.
#[derive(Debug, PartialEq, Eq)]
pub struct NoLogin {
    pub server: String,
    pub file: PathBuf,
}

/// The profile to work on; `None` when nothing names one, which is somebody
/// who never logged in. A project file names its server, never a profile:
/// the profile is the one logged in to that server, the current one when
/// several are.
pub fn profile(
    asked: Option<Chosen<String>>,
    project: Option<&Project>,
    logins: &[Login],
    current: Option<String>,
) -> std::result::Result<Option<Chosen<String>>, NoLogin> {
    if asked.is_some() {
        return Ok(asked);
    }
    let Some(project) = project else {
        return Ok(current.map(|name| Chosen::new(name, Source::Profile)));
    };
    let server = project.server();
    let login = logged_in(logins, &server, current.as_deref()).ok_or_else(|| NoLogin {
        server: server.clone(),
        file: project.path().to_owned(),
    })?;
    let source = Source::File(project.path().to_owned());
    Ok(Some(Chosen::new(login.profile.clone(), source)))
}

/// The profile logged in to `server`: the current one when it is, else the
/// first by name.
fn logged_in<'a>(logins: &'a [Login], server: &str, current: Option<&str>) -> Option<&'a Login> {
    let there = || logins.iter().filter(|login| login.server == server);
    there()
        .find(|login| current == Some(login.profile.as_str()))
        .or_else(|| there().next())
}

/// The database a command connects to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub database: Chosen<DatabaseName>,
    pub role: Option<Chosen<RoleName>>,
    /// The entry of the project file the database was found in.
    pub entry: Option<Entry>,
}

/// Parse only the winning source. A valid option overrides a malformed
/// environment variable just as it overrides any other setting.
fn named<T: std::str::FromStr>(
    option: Option<T>,
    key: &'static str,
    env: &impl Fn(&str) -> Option<String>,
    invalid: &'static str,
) -> Result<Option<Chosen<T>>> {
    if let Some(value) = option {
        return Ok(Some(Chosen::new(value, Source::Option)));
    }
    env(key)
        .filter(|v| !v.is_empty())
        .map(|value| {
            value
                .parse()
                .map(|name| Chosen::new(name, Source::Variable(key)))
                .map_err(|_| fail_as(ErrorKind::Usage, invalid))
        })
        .transpose()
}

/// What `database` and `role` stand for. A name is looked up in the project
/// first, as an alias then as a database; one the project does not know is
/// the name of a database. Without a name, the default of the project.
pub fn target(
    database: Option<Chosen<DatabaseName>>,
    role: Option<Chosen<RoleName>>,
    project: Option<&Project>,
) -> Result<Target> {
    let file = |project: &Project| Source::File(project.path().to_owned());
    let (database, entry) = match (database, project) {
        (Some(Chosen { value, source }), project) => {
            let entry = project.and_then(|project| project.lookup(&value));
            let name = match entry {
                Some(entry) => entry.database.clone(),
                None => value,
            };
            (Chosen::new(name, source), entry.zip(project))
        }
        (None, Some(project)) => {
            let entry = project.default();
            let database = Chosen::new(entry.database.clone(), file(project));
            (database, Some((entry, project)))
        }
        (None, None) => {
            return Err(fail_as(
                ErrorKind::Usage,
                format!(
                    "which database? name one (`pyle db ls` lists them), \
                 or give the project a `{}`",
                    project::FILE_NAME
                ),
            ));
        }
    };
    let from_entry = |(entry, project): (&Entry, &Project)| {
        let role = entry.role.clone()?;
        Some(Chosen::new(role, file(project)))
    };
    Ok(Target {
        database,
        role: role.or_else(|| entry.and_then(from_entry)),
        entry: entry.map(|(entry, _)| entry.clone()),
    })
}

/// What a command is run with: the home, the project of the current
/// directory and the profile the command line or the environment names.
pub struct Context {
    pub home: Home,
    found: Option<Project>,
    asked_profile: Option<Chosen<String>>,
}

/// The profile logged in to `server`, the current one first.
pub fn login_for(home: &Home, server: &str) -> Option<String> {
    let current = home.current();
    let logins = logins(home);
    let login = logged_in(&logins, server, current.as_deref())?;
    Some(login.profile.clone())
}

fn logins(home: &Home) -> Vec<Login> {
    let names = home.profiles().into_iter();
    names
        .filter_map(|profile| {
            let server = home.profile(&profile).load().ok()??.server;
            Some(Login { profile, server })
        })
        .collect()
}

fn variable(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

impl Context {
    pub fn load(profile: Option<String>) -> Result<Self> {
        let found = match std::env::current_dir() {
            Ok(directory) => project::load(&directory)?,
            // A directory that was removed under us holds no project.
            Err(_) => None,
        };
        Ok(Self {
            home: Home::locate()?,
            found,
            asked_profile: asked(profile, PROFILE_VARIABLE, &variable),
        })
    }

    /// The profile `--profile` or `PYLE_PROFILE` names.
    pub fn asked_profile(&self) -> Option<String> {
        let asked = self.asked_profile.as_ref();
        asked.map(|asked| asked.value.clone())
    }

    /// The project file of the current directory, whatever profile is used.
    pub fn found(&self) -> Option<&Project> {
        self.found.as_ref()
    }

    /// The project, unless a profile was asked for that is for another
    /// server: its databases are not the ones the file speaks of.
    pub fn project(&self) -> Option<&Project> {
        let project = self.found.as_ref()?;
        let same_server = |asked: &Chosen<String>| {
            let profile = self.home.profile(&asked.value).load();
            matches!(profile, Ok(Some(profile)) if profile.server == project.server())
        };
        match &self.asked_profile {
            Some(asked) if !same_server(asked) => None,
            _ => Some(project),
        }
    }

    /// The profile to work on, and what named it.
    pub fn profile(&self) -> Result<Option<Chosen<String>>> {
        let logins = logins(&self.home);
        let asked = self.asked_profile.clone();
        profile(asked, self.found(), &logins, self.home.current()).map_err(|missing| {
            let message = format!(
                "not logged in to {}, the server of {}: run `pyle login`",
                missing.server,
                missing.file.display()
            );
            fail_as(ErrorKind::NotLoggedIn, message)
        })
    }

    pub fn profile_name(&self) -> Result<Option<String>> {
        Ok(self.profile()?.map(|chosen| chosen.value))
    }

    /// The database and the role of a command given `database` and `role`.
    pub fn target(&self, database: Option<DatabaseName>, role: Option<RoleName>) -> Result<Target> {
        target(
            named(
                database,
                DATABASE_VARIABLE,
                &variable,
                "invalid database name",
            )?,
            named(role, ROLE_VARIABLE, &variable, "invalid role name")?,
            self.project(),
        )
    }

    /// The database `name` stands for in the project: itself, unless it is
    /// an alias.
    pub fn database(&self, name: DatabaseName) -> DatabaseName {
        let entry = self.project().and_then(|project| project.lookup(&name));
        entry.map_or(name, |entry| entry.database.clone())
    }
}

#[cfg(test)]
mod tests;
