//! The command line: what `pgate` can be asked, as clap reads it.

use std::net::IpAddr;
use std::num::{NonZeroU32, NonZeroU64};

use clap::{Parser, Subcommand};

use pgate_common::{DatabaseName, RequestId, RoleName, SessionId};

use crate::admin;
use crate::project::EnvName;
use crate::run::Rename;

#[derive(Parser)]
#[command(
    name = "pgate",
    version,
    about = "PostgreSQL access through your SSO identity"
)]
pub struct Cli {
    /// Profile to use (one per server). Defaults to `PGATE_PROFILE`, then to
    /// the server of the project file, then to the last login.
    #[arg(long, global = true)]
    pub profile: Option<String>,
    /// Output for programs: one JSON document on stdout, errors as JSON on
    /// stderr (docs/cli-json.md).
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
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
        /// Authenticate the way this database asks for: at the level it
        /// requires, or again when it wants a recent login.
        #[arg(long, value_name = "DATABASE", conflicts_with = "force")]
        step_up: Option<DatabaseName>,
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
    /// Run a command with a tunnel to each of its databases, their URLs in
    /// its environment: `pgate run -- npm run dev`.
    Run {
        /// Aliases of the project file or database names. Without one, the
        /// database of PGATE_DATABASE, else every database of the project.
        databases: Vec<String>,
        /// Role to connect as, with one database. Defaults to PGATE_ROLE,
        /// then to the role of the project file.
        #[arg(long)]
        role: Option<String>,
        /// The variable that receives the URL of one database, for this run.
        #[arg(long = "env", value_name = "DATABASE=VARIABLE")]
        env: Vec<Rename>,
        /// The variable that receives the URL, with one database.
        #[arg(long, value_name = "VARIABLE", conflicts_with = "env", value_parser = env_name)]
        env_name: Option<EnvName>,
        /// The command and its arguments, after `--`.
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Temporary access to a role, on request.
    #[command(subcommand)]
    Request(RequestCommand),
    /// Locks, open sessions, audit trail (administrator role) and access
    /// requests to answer (approvers).
    #[command(subcommand)]
    Admin(AdminCommand),
}

#[derive(Subcommand)]
pub enum RequestCommand {
    /// Ask for a role `pgate db ls` lists as on request.
    Create {
        #[arg(long)]
        database: DatabaseName,
        #[arg(long)]
        role: RoleName,
        /// Why; shown to the approvers and kept in the audit trail.
        #[arg(long)]
        reason: String,
        /// For how long, from the approval (30m, 8h…).
        #[arg(long, value_parser = admin::parse_lock_ttl)]
        ttl: NonZeroU64,
    },
    /// List your requests and where they stand.
    Ls,
}

#[derive(Subcommand)]
pub enum AdminCommand {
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
    /// List the access requests waiting for an answer.
    Requests {
        /// The answered and expired ones too.
        #[arg(long)]
        all: bool,
    },
    /// Approve an access request, by the id `pgate admin requests` shows.
    Approve { id: RequestId },
    /// Refuse an access request.
    Deny {
        id: RequestId,
        /// Why; shown to the requester.
        #[arg(long)]
        reason: Option<String>,
    },
    /// Read what a recorded session ran, in order, and how each statement
    /// ended. With --json, the lines of the recording as they are kept, one
    /// JSON object per line.
    Replay {
        /// The session, by the id `pgate admin sessions` and the audit trail
        /// show.
        #[arg(long)]
        session: SessionId,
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
    },
}

#[derive(Subcommand)]
pub enum SessionsCommand {
    /// Close one session, by the id `pgate admin sessions` shows.
    Kill { id: String },
}

#[derive(Subcommand)]
pub enum DbCommand {
    /// List the databases and roles you may use.
    Ls,
    /// Open psql on a database.
    Connect {
        /// Database, or its alias in the project file. Defaults to
        /// `PGATE_DATABASE`, then to the default of the project file.
        database: Option<String>,
        /// PostgreSQL role to use. Defaults to `PGATE_ROLE`, then to the role
        /// of the project file; else the server picks it.
        #[arg(long)]
        role: Option<String>,
        /// Passed to psql as they are, after `--`.
        #[arg(last = true)]
        psql_args: Vec<String>,
    },
    /// Print the PG* environment of a connection, for `eval "$(pgate db env <database>)"`.
    Env {
        /// Database, or its alias in the project file. Defaults to
        /// `PGATE_DATABASE`, then to the default of the project file.
        database: Option<String>,
        /// PostgreSQL role to use. Defaults to `PGATE_ROLE`, then to the role
        /// of the project file; else the server picks it.
        #[arg(long)]
        role: Option<String>,
    },
    /// Open a local tunnel for other clients (DBeaver, DataGrip, apps).
    Proxy {
        /// Database, or its alias in the project file. Defaults to
        /// `PGATE_DATABASE`, then to the default of the project file.
        database: Option<String>,
        /// PostgreSQL role to use. Defaults to `PGATE_ROLE`, then to the role
        /// of the project file; else the server picks it.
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
    /// Run one SQL statement, read only unless --write, and print its rows.
    #[command(override_usage = "pgate db query [OPTIONS] [DATABASE] <SQL>")]
    Query {
        /// The database, or its alias in the project file, then the
        /// statement. Without a database, `PGATE_DATABASE`, then the default
        /// of the project file.
        #[arg(value_name = "SQL", num_args = 1..=2, required = true)]
        arguments: Vec<String>,
        /// PostgreSQL role to use. Defaults to `PGATE_ROLE`, then to the role
        /// of the project file; else your only role, or the one that reads.
        #[arg(long)]
        role: Option<String>,
        /// Commit the statement. Without it the transaction is READ ONLY.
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
        /// `PGATE_DATABASE`, then to the default of the project file.
        database: Option<String>,
        /// Only this table or view: `name` or `schema.name`.
        table: Option<String>,
        /// PostgreSQL role to use. Defaults to `PGATE_ROLE`, then to the role
        /// of the project file; else your only role, or the one that reads.
        #[arg(long)]
        role: Option<String>,
    },
}

/// The arguments of `pgate db query`: `[DATABASE] SQL`.
pub fn database_and_sql(mut arguments: Vec<String>) -> (Option<String>, String) {
    let sql = arguments.pop().unwrap_or_default();
    (arguments.pop(), sql)
}

/// At most a million rows.
fn parse_limit(text: &str) -> Result<NonZeroU32, String> {
    match text.trim().parse::<NonZeroU32>() {
        Ok(limit) if limit.get() <= 1_000_000 => Ok(limit),
        _ => Err("expected a number of rows from 1 to 1000000".to_owned()),
    }
}

fn env_name(text: &str) -> Result<EnvName, String> {
    EnvName::new(text)
}

#[cfg(test)]
mod tests;
