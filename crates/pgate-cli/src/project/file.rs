//! The content of a project file. What is written is read leniently
//! ([`Written`]) and then checked as a whole: a [`Project`] has a server, at
//! least one database, exactly one default and no variable given twice.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use pgate_common::{DatabaseName, RoleName};
use serde::Deserialize;

use super::{Alias, EnvName};

/// The file as written: the keys of both forms, all optional.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Written {
    server: String,
    database: Option<DatabaseName>,
    role: Option<RoleName>,
    databases: Option<BTreeMap<Alias, WrittenEntry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WrittenEntry {
    database: DatabaseName,
    role: Option<RoleName>,
    env: Option<EnvName>,
    #[serde(default)]
    default: bool,
}

/// One database of the project.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub alias: Alias,
    pub database: DatabaseName,
    /// The role to connect as; without one the server picks it.
    pub role: Option<RoleName>,
    /// The variable `pgate run` hands the URL of this database in.
    pub env: EnvName,
}

/// A project file, checked.
#[derive(Clone, Debug)]
pub struct Project {
    path: PathBuf,
    server: url::Url,
    /// Never empty.
    databases: Vec<Entry>,
    /// Index in `databases` of the one commands use when none is named.
    default: usize,
}

impl Project {
    /// Reads the text of the file at `path`.
    pub fn parse(text: &str, path: PathBuf) -> Result<Self, String> {
        let written: Written = toml::from_str(text).map_err(|error| error.to_string())?;
        let (server, _) =
            crate::commands::normalize_server(&written.server).map_err(|error| error.message)?;
        let (databases, default) = match (written.database, written.databases) {
            (Some(_), Some(_)) => {
                return Err(
                    "`database` and `[databases.<alias>]` do not mix: one form or the other"
                        .to_owned(),
                );
            }
            (None, None) => {
                return Err(
                    "no database: set `database`, or a `[databases.<alias>]` table".to_owned(),
                );
            }
            (None, Some(_)) if written.role.is_some() => {
                return Err(
                    "`role` at the top goes with `database`: with `[databases.<alias>]`, \
                     each database has its own"
                        .to_owned(),
                );
            }
            (Some(database), None) => (vec![single(database, written.role)?], 0),
            (None, Some(databases)) => many(databases)?,
        };
        Ok(Self {
            path,
            server,
            databases,
            default,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Base URL of the pgate server, as a profile keeps it.
    pub fn server(&self) -> String {
        self.server.as_str().trim_end_matches('/').to_owned()
    }

    pub fn server_url(&self) -> &url::Url {
        &self.server
    }

    pub fn databases(&self) -> &[Entry] {
        &self.databases
    }

    /// The database of the commands that name none.
    pub fn default(&self) -> &Entry {
        &self.databases[self.default]
    }

    /// The entry `name` stands for: an alias first, else a database name.
    pub fn lookup(&self, name: &str) -> Option<&Entry> {
        let by_alias = self.databases.iter().find(|e| e.alias.as_str() == name);
        by_alias.or_else(|| self.databases.iter().find(|e| e.database.as_str() == name))
    }
}

/// The short form: one database, under its own name, in `DATABASE_URL`.
fn single(database: DatabaseName, role: Option<RoleName>) -> Result<Entry, String> {
    let alias = Alias::new(database.as_str()).map_err(|_| {
        format!(
            "the database `{database}` needs an alias: write it as \
             `[databases.<alias>]` with `database = \"{database}\"`"
        )
    })?;
    Ok(Entry {
        alias,
        database,
        role,
        env: EnvName::database_url(),
    })
}

fn many(written: BTreeMap<Alias, WrittenEntry>) -> Result<(Vec<Entry>, usize), String> {
    if written.is_empty() {
        return Err("`[databases]` is empty".to_owned());
    }
    let alone = written.len() == 1;
    let defaults: Vec<&Alias> = written
        .iter()
        .filter(|(_, entry)| entry.default)
        .map(|(alias, _)| alias)
        .collect();
    let default = match defaults.as_slice() {
        [one] => (*one).clone(),
        [] if alone => written.keys().next().cloned().expect("not empty"),
        [] => {
            return Err(
                "several databases and no default: add `default = true` to one of them".to_owned(),
            );
        }
        [first, second, ..] => {
            return Err(format!(
                "`{first}` and `{second}` are both `default = true`: one database only"
            ));
        }
    };

    let mut databases: Vec<Entry> = Vec::new();
    for (alias, entry) in written {
        let env = match entry.env {
            Some(env) => env,
            None if alias == default => EnvName::database_url(),
            None => EnvName::for_alias(&alias)?,
        };
        if let Some(other) = databases.iter().find(|other| other.env == env) {
            return Err(format!(
                "`{}` and `{alias}` would both be handed in the variable {env}: \
                 give each its own `env`",
                other.alias
            ));
        }
        databases.push(Entry {
            alias,
            database: entry.database,
            role: entry.role,
            env,
        });
    }
    let index = databases.iter().position(|entry| entry.alias == default);
    Ok((databases, index.expect("the default is one of them")))
}
