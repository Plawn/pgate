//! `pgate` — the user-facing CLI. No r2e here: this binary ships to laptops.

mod admin;
mod callback;
mod commands;
mod db;
mod error;
mod http;
mod oidc;
mod session;
mod store;
mod tunnel;

use std::net::IpAddr;
use std::num::NonZeroU64;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pgate",
    version,
    about = "PostgreSQL access through your SSO identity"
)]
struct Cli {
    /// Profile to use (one per server). Defaults to the last login.
    #[arg(long, global = true, env = "PGATE_PROFILE")]
    profile: Option<String>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in through Keycloak and obtain a short-lived client certificate.
    Login {
        /// URL of the pgate server. Optional once a profile knows it.
        #[arg(long, env = "PGATE_SERVER")]
        server: Option<String>,
        /// Log in from another device: prints a URL and a code (no local browser needed).
        #[arg(long)]
        device: bool,
        /// Print the login URL instead of opening the browser.
        #[arg(long, conflicts_with = "device")]
        no_browser: bool,
        /// Go through the identity provider even if the session is still valid.
        #[arg(long)]
        force: bool,
        /// Seconds to wait for the browser to come back.
        #[arg(long, default_value_t = 300, value_parser = clap::value_parser!(u64).range(1..))]
        timeout: u64,
    },
    /// Show the current identity and certificate validity.
    Status,
    /// Revoke the session and remove the local key, certificate and token.
    Logout,
    /// Database access.
    #[command(subcommand)]
    Db(DbCommand),
    /// Revocation: locks and open sessions (needs the administrator role).
    #[command(subcommand)]
    Admin(AdminCommand),
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Lock a user: no certificate, no new session, open sessions closed.
    Lock {
        /// User name, as pgate last saw it (or a Keycloak id with --sub).
        user: String,
        /// Why; shown to the user and kept in the audit trail.
        #[arg(long)]
        reason: String,
        /// Lift the lock by itself after this long (30m, 8h, 7d…).
        #[arg(long, value_parser = admin::parse_lock_ttl)]
        ttl: Option<NonZeroU64>,
        /// USER is a Keycloak id (`sub`), for somebody pgate has never seen.
        #[arg(long)]
        sub: bool,
    },
    /// Remove a lock, named by user name or Keycloak id.
    Unlock { user: String },
    /// List the locks in force.
    Locks,
    /// List the open sessions, or close one.
    Sessions {
        #[command(subcommand)]
        action: Option<SessionsCommand>,
    },
    /// Read the audit trail: certificates, sessions, refusals, locks.
    Audit {
        /// Events of this user name.
        #[arg(long)]
        user: Option<String>,
        /// Events of this Keycloak id.
        #[arg(long)]
        sub: Option<String>,
        /// Events of this kind (pg_session_start, cert_issued, pg_query…).
        #[arg(long)]
        event: Option<String>,
        /// Events about this database.
        #[arg(long)]
        database: Option<String>,
        /// Events of one session, by the id `pgate admin sessions` shows.
        #[arg(long)]
        session: Option<String>,
        /// How far back to look (30m, 8h, 7d…).
        #[arg(long, value_parser = admin::parse_ttl)]
        since: Option<u64>,
        /// How many events at most, newest first (100 by default, 1000 at most).
        #[arg(long)]
        limit: Option<u32>,
        /// One JSON object per line, oldest first, instead of a table.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Subcommand)]
enum SessionsCommand {
    /// Close one session, by the id `pgate admin sessions` shows.
    Kill { id: String },
}

#[derive(Subcommand)]
enum DbCommand {
    /// List the databases and roles you may use.
    Ls,
    /// Open psql on a database.
    Connect {
        database: String,
        /// PostgreSQL role to use. Needed only when several are open to you.
        #[arg(long)]
        role: Option<String>,
        /// Passed to psql as they are, after `--`.
        #[arg(last = true)]
        psql_args: Vec<String>,
    },
    /// Print the PG* environment of a connection, for `eval "$(pgate db env <database>)"`.
    Env {
        database: String,
        /// PostgreSQL role to use. Needed only when several are open to you.
        #[arg(long)]
        role: Option<String>,
    },
    /// Open a local tunnel for other clients (DBeaver, DataGrip, apps).
    Proxy {
        database: String,
        /// PostgreSQL role to use. Needed only when several are open to you.
        #[arg(long)]
        role: Option<String>,
        /// Local port; 0 picks a free one.
        #[arg(long, default_value_t = 5433)]
        port: u16,
        /// Local address to listen on.
        #[arg(long, default_value = "127.0.0.1")]
        bind: IpAddr,
        /// Accept a --bind address other machines can reach. The tunnel asks
        /// for no password: whoever reaches it uses the database as you.
        #[arg(long)]
        allow_remote: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Login {
            server,
            device,
            no_browser,
            force,
            timeout,
        } => commands::login(commands::LoginOptions {
            server,
            profile: cli.profile,
            device,
            no_browser,
            force,
            timeout: Duration::from_secs(timeout),
        }),
        Command::Status => commands::status(cli.profile),
        Command::Logout => commands::logout(cli.profile),
        Command::Admin(AdminCommand::Lock {
            user,
            reason,
            ttl,
            sub,
        }) => admin::lock_target(&user, sub).and_then(|target| {
            admin::lock(admin::LockOptions {
                profile: cli.profile,
                target,
                reason,
                ttl_secs: ttl,
            })
        }),
        Command::Admin(AdminCommand::Unlock { user }) => admin::unlock(cli.profile, user),
        Command::Admin(AdminCommand::Locks) => admin::locks(cli.profile),
        Command::Admin(AdminCommand::Sessions { action: None }) => admin::sessions(cli.profile),
        Command::Admin(AdminCommand::Audit {
            user,
            sub,
            event,
            database,
            session,
            since,
            limit,
            json,
        }) => admin::audit(admin::AuditOptions {
            profile: cli.profile,
            query: pgate_common::api::AuditQuery {
                user,
                sub,
                event,
                database,
                session,
                since: None,
                limit,
            },
            since,
            json,
        }),
        Command::Admin(AdminCommand::Sessions {
            action: Some(SessionsCommand::Kill { id }),
        }) => admin::kill(cli.profile, id),
        Command::Db(DbCommand::Ls) => commands::db_ls(cli.profile),
        Command::Db(DbCommand::Connect {
            database,
            role,
            psql_args,
        }) => db::connect(cli.profile, database, role, psql_args),
        Command::Db(DbCommand::Env { database, role }) => db::env(cli.profile, database, role),
        Command::Db(DbCommand::Proxy {
            database,
            role,
            port,
            bind,
            allow_remote,
        }) => db::proxy(db::ProxyOptions {
            profile: cli.profile,
            database,
            role,
            bind,
            port,
            allow_remote,
        }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("pgate: {error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn proxy_port_defaults_to_5433() {
        let cli = Cli::parse_from(["pgate", "db", "proxy", "analytics"]);
        match cli.command {
            Command::Db(DbCommand::Proxy {
                database,
                port,
                bind,
                allow_remote,
                ..
            }) => {
                assert_eq!(database, "analytics");
                assert_eq!(port, 5433);
                assert!(bind.is_loopback());
                assert!(!allow_remote);
            }
            _ => panic!("expected `db proxy`"),
        }
    }

    #[test]
    fn psql_arguments_follow_a_double_dash() {
        let cli = Cli::parse_from([
            "pgate", "db", "connect", "demo", "--role", "demo_ro", "--", "-c", "select 1",
        ]);
        match cli.command {
            Command::Db(DbCommand::Connect {
                database,
                role,
                psql_args,
            }) => {
                assert_eq!(database, "demo");
                assert_eq!(role.as_deref(), Some("demo_ro"));
                assert_eq!(psql_args, ["-c", "select 1"]);
            }
            _ => panic!("expected `db connect`"),
        }
    }

    #[test]
    fn device_and_no_browser_are_exclusive() {
        assert!(Cli::try_parse_from(["pgate", "login", "--device", "--no-browser"]).is_err());
        assert!(Cli::try_parse_from(["pgate", "--profile", "prod", "login", "--device"]).is_ok());
    }
}
