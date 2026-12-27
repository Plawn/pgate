//! `pyle db connect`.

use pyle_common::{DatabaseName, RoleName};

use super::access::access;
use crate::error::{CliError, Result, fail};

/// `pyle db connect`: psql, with the certificate of the login.
pub fn connect(
    profile: Option<String>,
    database: DatabaseName,
    role: Option<RoleName>,
    psql_args: Vec<String>,
) -> Result<()> {
    let access = access(profile, database, role)?;
    if access.engine == pyle_common::Engine::Clickhouse {
        return super::proxy(super::ProxyOptions {
            profile: Some(access.dir.name),
            database: access.database,
            role: Some(RoleName::new(access.user).map_err(|e| fail(e.to_string()))?),
            bind: std::net::Ipv4Addr::LOCALHOST.into(),
            port: None,
            allow_remote: false,
            password_stdout: false,
            native: false,
        });
    }
    if access.profile.key_store.require_direct().is_err() {
        return local_connect(access, psql_args);
    }
    if matches!(
        access.engine,
        pyle_common::Engine::Doris | pyle_common::Engine::Mysql
    ) {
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
            .endpoint_ca(&access.profile, pyle_common::Protocol::Mysql)
        {
            cmd.arg(format!("--ssl-ca={}", ca.display()));
        }
        cmd.args(psql_args);
        return match cmd.status() {
            Ok(s) => std::process::exit(s.code().unwrap_or(1)),
            Err(e) => Err(fail(format!(
                "cannot run mysql: {e}. Use pyle db proxy instead"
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
             or open a tunnel for another client with `pyle db proxy`",
        )
    } else {
        fail(format!("cannot run psql: {error}"))
    }
}

/// Keep the relay in this process. The child receives only a local password.
fn local_connect(access: super::Access, args: Vec<String>) -> Result<()> {
    use crate::tunnel::{self, ApplicationName, Tunnel};
    let mysql = matches!(
        access.engine,
        pyle_common::Engine::Doris | pyle_common::Engine::Mysql
    );
    let tunnel = Tunnel {
        engine: access.engine,
        protocol: access.engine.default_protocol(),
        source: access.dir.into(),
        profile_server: access.profile.server,
        subject: access.profile.identity.sub,
        host: access.endpoint.host,
        port: access.endpoint.port,
        database: access.database.to_string(),
        user: access.user.clone(),
        local_password: None,
        application: ApplicationName::cli("connect"),
    };
    let runtime = tunnel::runtime()?;
    let running = crate::run::child::Running::default();
    let relay = runtime.block_on(async {
        crate::run::child::take_signals(&running).map_err(|e| fail(e.to_string()))?;
        tunnel.open_private().await
    })?;
    let mut command = std::process::Command::new(if mysql { "mysql" } else { "psql" });
    for name in crate::run::env::STALE {
        command.env_remove(name);
    }
    let port = relay.endpoint().port();
    if mysql {
        command
            .arg("--no-defaults")
            .arg("--protocol=TCP")
            .arg("--host=127.0.0.1")
            .arg(format!("--port={port}"))
            .arg(format!("--user={}", access.user))
            .arg(format!("--database={}", access.database))
            .env("MYSQL_PWD", relay.password());
    } else {
        command
            .env("PGHOST", "127.0.0.1")
            .env("PGPORT", port.to_string())
            .env("PGDATABASE", access.database.as_str())
            .env("PGUSER", access.user)
            .env("PGSSLMODE", "disable")
            .env("PGPASSWORD", relay.password());
    }
    let mut child = command.args(args).spawn().map_err(|e| {
        if mysql {
            fail(format!("cannot run mysql: {e}"))
        } else {
            launch_error(&e)
        }
    })?;
    let _ = running.set(child.id());
    let status = runtime
        .block_on(async move { tokio::task::spawn_blocking(move || child.wait()).await })
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
    drop(relay);
    std::process::exit(crate::run::child::exit_code(status))
}
