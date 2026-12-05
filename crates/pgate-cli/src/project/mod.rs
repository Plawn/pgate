//! `.pgate.toml`: what a repository says of the pgate server, the databases
//! and the roles it works with, so that commands run inside it need no
//! argument. See `docs/usage/project-file.md`.

mod file;
mod find;
mod names;
#[cfg(test)]
mod tests;

pub use self::file::{Entry, Project};
pub use self::find::{FILE_NAME, load};
pub use self::names::{Alias, EnvName};
