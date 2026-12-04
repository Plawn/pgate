//! `pgate db connect`, `pgate db env`, `pgate db proxy`: three ways to hand
//! the certificate of the current login to a PostgreSQL client.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::time::SystemTime;

use pgate_common::{DatabaseName, RoleName};

use crate::commands::{human_duration, not_logged_in, selected_profile, unix_secs};
use crate::error::{CliError, ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::session;
use crate::store::{Home, PgEndpoint, ProfileDir};
use crate::tunnel::{self, Tunnel};

pub const CERTIFICATE_EXPIRED: &str = "your certificate has expired: run `pgate login`";

/// One database of the current profile, ready to be connected to.
pub(crate) struct Access {
    pub(crate) dir: ProfileDir,
    pub(crate) endpoint: PgEndpoint,
    pub(crate) database: DatabaseName,
    /// What goes in the `user` of the startup message: the role asked for,
    /// else the user name, for which the server picks the role.
    pub(crate) user: String,
    /// Seconds of validity left on the certificate.
    remaining: u64,
}

pub(crate) fn access(
    profile: Option<String>,
    database: DatabaseName,
    role: Option<RoleName>,
) -> Result<Access> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;

    let now = unix_secs(SystemTime::now());
    if profile.not_after <= now {
        return Err(fail_as(ErrorKind::CertificateExpired, CERTIFICATE_EXPIRED));
    }
    for path in [dir.key_path(), dir.cert_path()] {
        if !path.is_file() {
            return Err(fail(format!(
                "{} is missing: run `pgate login`",
                path.display()
            )));
        }
    }
    // A profile written before the server said where its port is.
    if profile.pg.is_none() {
        session::refresh_pg_endpoint(&Http::new(), &dir, &mut profile)?;
    }
    let endpoint = profile.pg.clone().ok_or_else(not_logged_in)?;
    Ok(Access {
        user: role.map_or_else(
            || profile.identity.username.to_string(),
            RoleName::into_string,
        ),
        dir,
        endpoint,
        database,
        remaining: profile.not_after - now,
    })
}

impl Access {
    /// The libpq environment of a direct connection to pgated.
    fn environment(&self) -> Vec<(&'static str, String)> {
        let path = |path: &Path| path.to_string_lossy().into_owned();
        vec![
            ("PGHOST", self.endpoint.host.clone()),
            ("PGPORT", self.endpoint.port.to_string()),
            ("PGDATABASE", self.database.to_string()),
            ("PGUSER", self.user.clone()),
            ("PGSSLMODE", "verify-full".into()),
            ("PGSSLCERT", path(&self.dir.cert_path())),
            ("PGSSLKEY", path(&self.dir.key_path())),
            (
                "PGSSLROOTCERT",
                match self.dir.server_ca_path() {
                    Some(ca) => path(&ca),
                    // libpq 16 and later: the trust store of the machine.
                    None => "system".into(),
                },
            ),
        ]
    }
}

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

/// `pgate db env`: the same connection as shell `export` lines, for
/// `eval "$(pgate db env <database>)"`.
pub fn env(profile: Option<String>, database: DatabaseName, role: Option<RoleName>) -> Result<()> {
    let access = access(profile, database, role)?;
    let mut lines = String::new();
    for (name, value) in access.environment() {
        lines.push_str(&format!("export {name}={}\n", shell_quote(&value)));
    }
    print!("{lines}");
    Ok(())
}

/// `value` as one word of a POSIX shell.
fn shell_quote(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:@%+,=".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

pub struct ProxyOptions {
    pub profile: Option<String>,
    pub database: DatabaseName,
    pub role: Option<RoleName>,
    pub bind: IpAddr,
    pub port: u16,
    pub allow_remote: bool,
}

/// `pgate db proxy`: a local port any PostgreSQL client can use, without TLS
/// or password. Runs until interrupted.
pub fn proxy(options: ProxyOptions) -> Result<()> {
    if !options.bind.is_loopback() && !options.allow_remote {
        return Err(fail(format!(
            "refusing to listen on {}: whoever reaches that address would use the database as \
             you, without a password. Add --allow-remote if that is what you want",
            options.bind
        )));
    }
    let access = access(options.profile, options.database, options.role)?;
    let endpoint = access.endpoint.clone();
    let (database, user, remaining) = (
        access.database.to_string(),
        access.user.clone(),
        access.remaining,
    );
    let exposed = !options.bind.is_loopback();
    let tunnel = Tunnel {
        dir: access.dir,
        host: endpoint.host.clone(),
        port: endpoint.port,
        database: access.database.into_string(),
        user: access.user,
        application: tunnel::ApplicationName::cli("proxy"),
    };
    tunnel::run(
        tunnel,
        SocketAddr::new(options.bind, options.port),
        move |local| {
            // Clients on this machine are told the loopback address even when
            // the tunnel listens more widely.
            let shown = if local.ip().is_unspecified() || local.ip().is_loopback() {
                SocketAddr::new(
                    if local.is_ipv4() {
                        IpAddr::from([127, 0, 0, 1])
                    } else {
                        local.ip()
                    },
                    local.port(),
                )
            } else {
                local
            };
            println!(
                "Tunnel open on {local}: database {database} as {user}, through {}:{}.",
                endpoint.host, endpoint.port
            );
            println!(
                "Certificate valid for {}; after a `pgate login` the tunnel uses the new one.",
                human_duration(remaining)
            );
            println!();
            println!("{}", connection_urls(shown, &database, &user));
            println!();
            println!(
                "No TLS, no password: the tunnel authenticates for you. Database and role are \
                 the ones above, whatever the client asks for."
            );
            if exposed {
                println!(
                    "WARNING: listening on {local}: every machine that reaches it uses the \
                     database as you."
                );
            } else {
                println!("Any program on this machine can connect while it runs.");
            }
            println!("Ctrl-C closes it.");
            // Scripts wait for these lines on a pipe.
            let _ = std::io::Write::flush(&mut std::io::stdout());
        },
    )
}

/// What to paste in an application, in DBeaver or in DataGrip.
fn connection_urls(local: SocketAddr, database: &str, user: &str) -> String {
    let (database, user) = (percent_encode(database), percent_encode(user));
    format!(
        "  URL   postgresql://{user}@{local}/{database}?sslmode=disable\n  \
           JDBC  jdbc:postgresql://{local}/{database}?user={user}&sslmode=disable"
    )
}

fn percent_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_quoted_for_the_shell_only_when_needed() {
        assert_eq!(shell_quote("verify-full"), "verify-full");
        assert_eq!(
            shell_quote("/home/al/.pgate/key.pem"),
            "/home/al/.pgate/key.pem"
        );
        assert_eq!(shell_quote("my db"), "'my db'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf ~)"), "'$(rm -rf ~)'");
        assert_eq!(shell_quote(""), "''");
    }

    #[test]
    fn connection_urls_escape_names() {
        let local: SocketAddr = "127.0.0.1:5433".parse().unwrap();
        assert_eq!(
            connection_urls(local, "demo", "alice"),
            "  URL   postgresql://alice@127.0.0.1:5433/demo?sslmode=disable\n  \
               JDBC  jdbc:postgresql://127.0.0.1:5433/demo?user=alice&sslmode=disable"
        );
        let odd = connection_urls(local, "my db", "a@b");
        assert!(odd.contains("postgresql://a%40b@127.0.0.1:5433/my%20db?"));
        assert!(odd.contains("/my%20db?user=a%40b&"));
    }
}
