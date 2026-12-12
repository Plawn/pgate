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
    if access.engine == pgate_common::Engine::Clickhouse {
        return super::proxy(super::ProxyOptions {
            profile: Some(access.dir.name),
            database: access.database,
            role: Some(RoleName::new(access.user).map_err(|e| fail(e.to_string()))?),
            bind: std::net::Ipv4Addr::LOCALHOST.into(),
            port: None,
            allow_remote: false,
            native: false,
        });
    }
    if access.engine == pgate_common::Engine::Doris {
        let mut cmd = std::process::Command::new("mysql");
        cmd.env_remove("MYSQL_PWD")
            .arg("--no-defaults")
            .arg("--protocol=TCP")
            .arg(format!("--host={}", access.endpoint.host))
            .arg(format!("--port={}", access.endpoint.port))
            .arg(format!("--database={}", access.database))
            .arg(format!("--user={}", access.user))
            .arg("--ssl-mode=VERIFY_IDENTITY")
            .arg(format!(
                "--ssl-cert={}",
                access.dir.cert_path(&access.profile).display()
            ))
            .arg(format!(
                "--ssl-key={}",
                access.dir.key_path(&access.profile).display()
            ));
        if let Some(ca) = access
            .dir
            .endpoint_ca(&access.profile, pgate_common::Protocol::Mysql)
        {
            cmd.arg(format!("--ssl-ca={}", ca.display()));
        }
        cmd.args(psql_args);
        return match cmd.status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => Err(fail(format!(
                "cannot run mysql: {e}. Use pgate db proxy instead"
            ))),
        };
    }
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
