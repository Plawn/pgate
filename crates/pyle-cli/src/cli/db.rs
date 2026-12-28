//! `pyle db …` on the command line.

use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroU64};

use clap::Subcommand;
use pyle_common::{DatabaseName, RoleName};

use crate::admin;

#[derive(Subcommand)]
pub enum DbCommand {
    /// List the databases and roles you may use.
    Ls,
    /// Open psql or mysql, or a ClickHouse HTTP tunnel.
    Connect {
        /// Database, or its alias in the project file. Defaults to
        /// `PYLE_DATABASE`, then to the default of the project file.
        database: Option<DatabaseName>,
        /// Database role to use. Defaults to `PYLE_ROLE`, then to the role
        /// of the project file; else the server picks it.
        #[arg(long)]
        role: Option<RoleName>,
        /// Passed to psql or mysql as they are, after `--`.
        #[arg(last = true)]
        psql_args: Vec<String>,
    },
    /// Explicit file profiles only. Print the direct mTLS environment for `eval "$(pyle db env <database>)"`.
    Env {
        /// Database, or its alias in the project file. Defaults to
        /// `PYLE_DATABASE`, then to the default of the project file.
        database: Option<DatabaseName>,
        /// Database role to use. Defaults to `PYLE_ROLE`, then to the role
        /// of the project file; else the server picks it.
        #[arg(long)]
        role: Option<RoleName>,
    },
    /// Open a local tunnel for other clients (DBeaver, DataGrip, apps).
    Proxy {
        /// Database, or its alias in the project file. Defaults to
        /// `PYLE_DATABASE`, then to the default of the project file.
        database: Option<DatabaseName>,
        /// Database role to use. Defaults to `PYLE_ROLE`, then to the role
        /// of the project file; else the server picks it.
        #[arg(long)]
        role: Option<RoleName>,
        /// Local port (5433, 8123 or 3306). 0 picks a free port.
        #[arg(long, value_name = "PORT")]
        port: Option<u16>,
        /// Local address to listen on.
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        /// Allow a non-loopback bind. The client-to-tunnel link has no TLS.
        #[arg(long)]
        allow_remote: bool,
        /// Write the temporary password to stdout even when redirected.
        /// Use only with a private pipe, never with logs.
        #[arg(long)]
        password_stdout: bool,
        /// Use the optional ClickHouse Native transport on port 9000 locally.
        #[arg(long)]
        native: bool,
    },
    /// Run one SQL statement, read only unless --write, and print its rows.
    #[command(override_usage = "pyle db query [OPTIONS] [DATABASE] <SQL>")]
    Query {
        /// The database, or its alias in the project file, then the
        /// statement. Without a database, `PYLE_DATABASE`, then the default
        /// of the project file.
        #[arg(value_name = "SQL", num_args = 1..=2, required = true)]
        arguments: Vec<String>,
        /// Database role to use. Defaults to `PYLE_ROLE`, then to the role
        /// of the project file; else your only role, or the one that reads.
        #[arg(long)]
        role: Option<RoleName>,
        /// Permit writes. The default uses engine-specific read-only controls.
        #[arg(long)]
        write: bool,
        /// statement_timeout: 30s, 2m, or seconds.
        #[arg(long, default_value = "30s", value_parser = admin::parse_lock_ttl)]
        timeout: NonZeroU64,
        /// Rows printed at most; the output says when there were more.
        #[arg(long, default_value = "500", value_parser = parse_limit)]
        limit: NonZeroU32,
    },
    /// Tables, views, columns, keys and indexes of a database, by schema.
    Schema {
        /// Database, or its alias in the project file. Defaults to
        /// `PYLE_DATABASE`, then to the default of the project file.
        database: Option<DatabaseName>,
        /// Only this table or view: `name` or `schema.name`.
        table: Option<String>,
        /// Database role to use. Defaults to `PYLE_ROLE`, then to the role
        /// of the project file; else your only role, or the one that reads.
        #[arg(long)]
        role: Option<RoleName>,
    },
}

/// The arguments of `pyle db query`: `[DATABASE] SQL`.
pub fn database_and_sql(
    arguments: Vec<String>,
) -> crate::error::Result<(Option<DatabaseName>, String)> {
    use crate::error::{ErrorKind, fail_as};
    let mut args = arguments.into_iter();
    match (args.next(), args.next(), args.next()) {
        (Some(sql), None, None) => Ok((None, sql)),
        (Some(name), Some(sql), None) => {
            let database = DatabaseName::new(name)
                .map_err(|_| fail_as(ErrorKind::Usage, "invalid database name"))?;
            Ok((Some(database), sql))
        }
        _ => Err(fail_as(ErrorKind::Usage, "expected [DATABASE] SQL")),
    }
}

/// At most a million rows.
fn parse_limit(text: &str) -> Result<NonZeroU32, String> {
    match text.trim().parse::<NonZeroU32>() {
        Ok(limit) if limit.get() <= 1_000_000 => Ok(limit),
        _ => Err("expected a number of rows from 1 to 1000000".to_owned()),
    }
}
