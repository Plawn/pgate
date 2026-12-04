//! `pgate db connect`.

use pgate_common::{DatabaseName, RoleName};

use super::access::access;
use crate::error::{CliError, Result, fail};

/// `pgate db connect`: psql, with the certificate of the login.
pub fn connect(
    profile: Option<String>,
    database: DatabaseName,
    role: Option<RoleName>,
    psql_args: Vec<String>,
) -> Result<()> {
    let access = access(profile, database, role)?;
    let mut psql = std::process::Command::new("psql");
    psql.args(psql_args);
    // Leftovers of the caller's shell must not send psql elsewhere or make it
    // offer a password.
    for stale in [
        "PGHOSTADDR",
        "PGSERVICE",
        "PGPASSWORD",
        "PGPASSFILE",
        "PGSSLCRL",
        "PGSSLCRLDIR",
        "PGSSLNEGOTIATION",
        "PGREQUIRESSL",
        "PGCHANNELBINDING",
    ] {
        psql.env_remove(stale);
    }
    psql.envs(access.environment());
    Err(run(psql))
}

/// Hands the terminal over to `command`. Returns only to report a failure.
#[cfg(unix)]
fn run(mut command: std::process::Command) -> CliError {
    use std::os::unix::process::CommandExt;
    // Replacing ourselves leaves Ctrl-C and the exit status to psql.
    launch_error(&command.exec())
}

#[cfg(not(unix))]
fn run(mut command: std::process::Command) -> CliError {
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => launch_error(&error),
    }
}

fn launch_error(error: &std::io::Error) -> CliError {
    if error.kind() == std::io::ErrorKind::NotFound {
        fail(
            "psql was not found in your PATH: install the PostgreSQL client, \
             or open a tunnel for another client with `pgate db proxy`",
        )
    } else {
        fail(format!("cannot run psql: {error}"))
    }
}
