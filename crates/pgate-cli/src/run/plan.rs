//! What `pgate run` opens: which databases, under which role, and the
//! variable each URL is handed in. Decided from the command line, the
//! environment and the project file, before anything is contacted.

use std::str::FromStr;

use pgate_common::{DatabaseName, RoleName};

use crate::project::{Alias, Entry, EnvName, FILE_NAME, Project};

/// `--env <database>=<VARIABLE>`: the variable of one database, for this run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rename {
    /// An alias or a database name, as on the command line.
    pub database: String,
    pub env: EnvName,
}

impl FromStr for Rename {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        let (database, env) = text
            .split_once('=')
            .filter(|(database, _)| !database.is_empty())
            .ok_or_else(|| format!("`{text}`: expected <database>=<VARIABLE>"))?;
        Ok(Self {
            database: database.to_owned(),
            env: EnvName::new(env)?,
        })
    }
}

/// What the command line and the environment ask for.
pub struct Asked {
    /// The databases named before `--`: aliases or names.
    pub names: Vec<String>,
    /// `PGATE_DATABASE`, used when no database is named.
    pub variable: Option<String>,
    /// `--role`, else `PGATE_ROLE`.
    pub role: Option<RoleName>,
    pub renames: Vec<Rename>,
    /// `--env-name`: the variable of the only database.
    pub env_name: Option<EnvName>,
}

/// One database the command is given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Opened {
    /// What it goes by in the messages and in `--env`: its alias in the
    /// project, else its name.
    pub label: String,
    pub database: DatabaseName,
    /// The role to connect as; without one the server picks it.
    pub role: Option<RoleName>,
    /// The variable its URL is handed in.
    pub env: EnvName,
    /// The one the `PG*` variables speak of.
    pub default: bool,
}

/// A database selected, its variable not settled yet.
struct Pick {
    label: String,
    database: DatabaseName,
    role: Option<RoleName>,
    env: Option<EnvName>,
    /// The default of the project file.
    preferred: bool,
}

impl Pick {
    fn of_entry(entry: &Entry, project: &Project) -> Self {
        Self {
            label: entry.alias.to_string(),
            database: entry.database.clone(),
            role: entry.role.clone(),
            env: Some(entry.env.clone()),
            preferred: entry.alias == project.default().alias,
        }
    }
}

/// The databases to open. Those named, else the one of `PGATE_DATABASE`,
/// else every database of the project.
pub fn plan(asked: Asked, project: Option<&Project>) -> Result<Vec<Opened>, String> {
    let mut picks = select(&asked.names, asked.variable.as_deref(), project)?;

    if let Some(role) = asked.role {
        let [only] = picks.as_mut_slice() else {
            return Err(
                "a role (`--role`, PGATE_ROLE) goes with one database: with several, \
                 each has the role the project file gives it"
                    .to_owned(),
            );
        };
        only.role = Some(role);
    }

    match (asked.env_name, asked.renames.as_slice()) {
        (Some(_), [_, ..]) => {
            return Err("`--env-name` and `--env` do not mix: one or the other".to_owned());
        }
        (Some(env), []) => {
            let [only] = picks.as_mut_slice() else {
                return Err("`--env-name` goes with one database: with several, \
                     `--env <database>=<VARIABLE>` for each"
                    .to_owned());
            };
            only.env = Some(env);
        }
        (None, _) => rename(&mut picks, asked.renames)?,
    }

    let alone = picks.len() == 1;
    let preferred = picks.iter().position(|pick| pick.preferred).unwrap_or(0);
    let mut opened: Vec<Opened> = Vec::new();
    for (index, pick) in picks.into_iter().enumerate() {
        let env = match pick.env {
            Some(env) => env,
            None if alone => EnvName::database_url(),
            None => derived(&pick.label)?,
        };
        if let Some(other) = opened.iter().find(|other| other.env == env) {
            return Err(format!(
                "`{}` and `{}` would both be handed in the variable {env}: \
                 give one another with `--env {}=<VARIABLE>`",
                other.label, pick.label, pick.label
            ));
        }
        opened.push(Opened {
            label: pick.label,
            database: pick.database,
            role: pick.role,
            env,
            default: index == preferred,
        });
    }
    Ok(opened)
}

fn select(
    names: &[String],
    variable: Option<&str>,
    project: Option<&Project>,
) -> Result<Vec<Pick>, String> {
    let names: Vec<&str> = match (names, variable, project) {
        ([], None, Some(project)) => {
            let entries = project.databases().iter();
            return Ok(entries
                .map(|entry| Pick::of_entry(entry, project))
                .collect());
        }
        ([], None, None) => {
            return Err(format!(
                "which database? name one before `--` (`pgate db ls` lists them), \
                 or give the project a `{FILE_NAME}`"
            ));
        }
        ([], Some(variable), _) => vec![variable],
        (names, _, _) => names.iter().map(String::as_str).collect(),
    };
    let mut picks: Vec<Pick> = Vec::new();
    for name in names {
        let pick = match project.and_then(|project| project.lookup(name).zip(Some(project))) {
            Some((entry, project)) => Pick::of_entry(entry, project),
            None => Pick {
                label: name.to_owned(),
                database: DatabaseName::new(name)
                    .map_err(|_| format!("invalid database name `{name}`"))?,
                role: None,
                env: None,
                preferred: false,
            },
        };
        if picks.iter().any(|other| other.label == pick.label) {
            return Err(format!("`{}` is named twice", pick.label));
        }
        picks.push(pick);
    }
    Ok(picks)
}

/// Applies each `--env <database>=<VARIABLE>` to the database it names: by
/// its label first, else by its database name when one only has it.
fn rename(picks: &mut [Pick], renames: Vec<Rename>) -> Result<(), String> {
    let mut renamed: Vec<usize> = Vec::new();
    for Rename { database, env } in renames {
        let by_label = picks.iter().position(|pick| pick.label == database);
        let by_name = || {
            let mut named = (0..picks.len()).filter(|&i| picks[i].database.as_str() == database);
            match (named.next(), named.next()) {
                (Some(only), None) => Some(only),
                _ => None,
            }
        };
        let Some(index) = by_label.or_else(by_name) else {
            let labels: Vec<&str> = picks.iter().map(|pick| pick.label.as_str()).collect();
            return Err(format!(
                "`--env {database}={env}`: `{database}` is not one of the databases \
                 of this run ({})",
                labels.join(", ")
            ));
        };
        if renamed.contains(&index) {
            return Err(format!("`--env` names `{}` twice", picks[index].label));
        }
        renamed.push(index);
        picks[index].env = Some(env);
    }
    Ok(())
}

/// The variable of a database the project does not know, among several:
/// its name in capitals, `ANALYTICS_DATABASE_URL`.
fn derived(label: &str) -> Result<EnvName, String> {
    let explicit = || {
        format!(
            "`{label}` is not in the project file: say which variable receives its URL \
             with `--env {label}=<VARIABLE>`"
        )
    };
    let alias = Alias::new(label).map_err(|_| explicit())?;
    EnvName::for_alias(&alias).map_err(|_| explicit())
}

#[cfg(test)]
mod tests;
