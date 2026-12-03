//! The two names only a project file has: the alias a database goes by in
//! the repository, and the environment variable its URL is handed in.

use std::fmt;

use serde::Deserialize;

/// What a database is called in the project: a key of `[databases.<alias>]`,
/// and what commands are given in place of the database name.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct Alias(String);

impl Alias {
    pub fn new(text: impl Into<String>) -> Result<Self, String> {
        let text = text.into();
        let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.');
        let starts_well = text.starts_with(|c: char| c.is_ascii_alphanumeric());
        if !starts_well || text.len() > 63 || !text.chars().all(plain) {
            return Err(format!(
                "invalid alias `{text}`: letters, digits, `_`, `-` and `.`, \
                 starting with a letter or a digit, 63 at most"
            ));
        }
        Ok(Self(text))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Alias {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        Self::new(text)
    }
}

impl fmt::Display for Alias {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}

/// The environment variable a connection URL is handed in. Never one that
/// starts with `PG`: those belong to libpq, which reads them in every
/// client, and to pgate.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(try_from = "String")]
pub struct EnvName(String);

impl EnvName {
    pub fn new(text: impl Into<String>) -> Result<Self, String> {
        let text = text.into();
        let starts_well = text.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_');
        let plain = |c: char| c.is_ascii_alphanumeric() || c == '_';
        if !starts_well || !text.chars().all(plain) {
            return Err(format!(
                "`{text}` is not the name of an environment variable: \
                 letters, digits and `_`, not starting with a digit"
            ));
        }
        if text.to_ascii_uppercase().starts_with("PG") {
            return Err(format!(
                "`{text}` cannot receive a connection URL: the variables that start with PG \
                 are read by libpq and by pgate"
            ));
        }
        Ok(Self(text))
    }

    /// `DATABASE_URL`: where most tools look.
    pub fn database_url() -> Self {
        Self("DATABASE_URL".to_owned())
    }

    /// What a database is given when the file names no variable: the alias in
    /// capitals, `ANALYTICS_DATABASE_URL`.
    pub fn for_alias(alias: &Alias) -> Result<Self, String> {
        let upper = alias.as_str().chars().map(|c| match c {
            c if c.is_ascii_alphanumeric() => c.to_ascii_uppercase(),
            _ => '_',
        });
        Self::new(format!("{}_DATABASE_URL", upper.collect::<String>()))
    }
}

impl TryFrom<String> for EnvName {
    type Error = String;
    fn try_from(text: String) -> Result<Self, String> {
        Self::new(text)
    }
}

impl fmt::Display for EnvName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(&self.0)
    }
}
