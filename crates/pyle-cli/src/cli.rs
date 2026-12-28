//! The command line: what `pyle` can be asked, as clap reads it.

use std::num::NonZeroU64;

use clap::{Parser, Subcommand};

use pyle_common::{DatabaseName, HostName, OsUser, RequestId, RoleName, SessionId};

use crate::admin;
use crate::project::EnvName;
use crate::run::Rename;

mod db;

pub use self::db::{DbCommand, database_and_sql};

#[derive(Parser)]
#[command(
    name = "pyle",
    version,
    about = "Database and SSH access through your SSO identity"
)]
pub struct Cli {
    /// Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to
    /// the server of the project file, then to the last login.
    #[arg(long, global = true)]
    pub profile: Option<String>,
    /// Output for programs: one JSON document on stdout, errors as JSON on
    /// stderr (docs/usage/cli-json.md).
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Check a local signed PostgreSQL audit journal.
    #[command(subcommand)]
    Audit(AuditCommand),
    /// Review standalone database policy files offline.
    #[command(subcommand)]
    Policy(crate::policy::Action),
    /// Explain roles visible to this login, including requests and step-up requirements.
    Explain {
        database: DatabaseName,
        #[arg(long)]
        role: Option<RoleName>,
    },
    /// Check local settings and pyled availability without logging in.
    Doctor(crate::diagnostics::Options),
    /// Write a shareable JSON report without identities, logs or credentials.
    SupportBundle {
        #[command(flatten)]
        checks: crate::diagnostics::Options,
        /// New file to create. Without this option, print the report to stdout.
        #[arg(long)]
        output: Option<std::path::PathBuf>,
    },
    /// Use the separate pyle-agent session without reading a login profile.
    #[command(subcommand)]
    Agent(crate::local_agent::Action),
    /// Log in through Keycloak and obtain a short-lived client certificate.
    Login {
        /// URL of the pyle server. Optional once a profile knows it.
        #[arg(long, env = "PYLE_SERVER", hide_env_values = true)]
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
    /// SSH bastion access.
    #[command(subcommand)]
    Ssh(SshCommand),
    /// Run a command with a tunnel to each of its databases, their URLs in
    /// its environment: `pyle run -- npm run dev`.
    Run {
        /// Read one short-lived OIDC token from stdin, with no saved login.
        /// Pin the control API URL and specify a role for every database.
        #[arg(long, value_name = "URL")]
        workload_server: Option<String>,
        /// Obtain a server-scoped certificate for one permanent read-only PostgreSQL role.
        #[arg(long)]
        delegate: bool,
        /// Aliases of the project file or database names. Without one, the
        /// database of PYLE_DATABASE, else every database of the project.
        databases: Vec<String>,
        /// Role to connect as, with one database. Defaults to PYLE_ROLE,
        /// then to the role of the project file.
        #[arg(long)]
        role: Option<RoleName>,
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
    /// Serve the databases to a coding agent, read only, over the Model
    /// Context Protocol on stdin and stdout (docs/usage/mcp.md).
    Mcp {
        /// Look for the project file from this directory rather than the
        /// current one: `${CLAUDE_PROJECT_DIR}` in a Claude Code plugin.
        #[arg(long, value_name = "DIRECTORY")]
        project_dir: Option<std::path::PathBuf>,
    },
    /// Temporary access to a role, on request.
    #[command(subcommand)]
    Request(RequestCommand),
    /// List this user's devices or prepare an enrollment.
    #[command(subcommand)]
    Device(DeviceCommand),
    /// Locks, open sessions, audit trail (administrator role) and access
    /// requests to answer (approvers).
    #[command(subcommand)]
    Admin(AdminCommand),
}

#[derive(Subcommand)]
pub enum RequestCommand {
    /// Ask for a role `pyle db ls` lists as on request.
    Create {
        #[arg(long)]
        database: DatabaseName,
        #[arg(long)]
        role: RoleName,
        /// Why; shown to the approvers and kept in the audit trail.
        #[arg(long)]
        reason: pyle_common::Reason,
        /// For how long, from the approval (30m, 8h…).
        #[arg(long, value_parser = admin::parse_lock_ttl)]
        ttl: NonZeroU64,
    },
    /// List your requests and where they stand.
    Ls,
}

#[derive(Subcommand)]
pub enum DeviceCommand {
    /// Print the local public fingerprint before logging in (Keycloak subject).
    Id {
        #[arg(long)]
        server: String,
        #[arg(long)]
        sub: pyle_common::Sub,
    },
    /// List your enrolled devices.
    Ls,
}

#[derive(Subcommand)]
pub enum DeviceAction {
    Ls,
    /// Approve a pending device after verifying its fingerprint.
    Approve {
        id: pyle_common::DeviceId,
        #[arg(long, default_value = "approved by administrator")]
        reason: pyle_common::decision::DecisionReason,
    },
    /// Permanently revoke a device and close its active database sessions.
    Revoke {
        id: pyle_common::DeviceId,
        #[arg(long)]
        reason: pyle_common::decision::DecisionReason,
    },
}

#[derive(Subcommand)]
pub enum AdminCommand {
    /// List active delegations or revoke one certificate without locking its parent.
    Delegations {
        #[arg(long, requires = "reason", value_name = "SERIAL")]
        revoke: Option<pyle_common::CertificateSerial>,
        #[arg(long, requires = "revoke")]
        reason: Option<pyle_common::decision::DecisionReason>,
    },
    /// List devices, approve enrollment or revoke access.
    Devices {
        #[command(subcommand)]
        action: Option<DeviceAction>,
    },
    /// Lock a user: no certificate, no new session, open sessions closed.
    Lock {
        /// User name, as pyle last saw it (or a Keycloak id with --sub).
        user: String,
        /// Why; shown to the user and kept in the audit trail.
        #[arg(long)]
        reason: pyle_common::Reason,
        /// Lift the lock by itself after this long (30m, 8h, 7d…).
        #[arg(long, value_parser = admin::parse_lock_ttl)]
        ttl: Option<NonZeroU64>,
        /// USER is a Keycloak id (`sub`), for somebody pyle has never seen.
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
    /// Approve an access request, by the id `pyle admin requests` shows.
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
        /// The session, by the id `pyle admin sessions` and the audit trail
        /// show.
        #[arg(long)]
        session: SessionId,
        /// Export an SSH session recording as an asciinema v2 `.cast` file.
        #[arg(long, value_name = "FILE")]
        export_cast: Option<std::path::PathBuf>,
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
        /// Events of one session, by the id `pyle admin sessions` shows.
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
pub enum SshCommand {
    /// List SSH hosts and OS logins you can connect to.
    Ls,
    /// Open an SSH session (or run a command / port forward) through the bastion.
    Connect {
        /// Target SSH host name (`pyle ssh ls`).
        host: HostName,
        /// OS login on the target host (optional when only one login is allowed).
        #[arg(long, short = 'l')]
        login: Option<OsUser>,
        /// Local TCP port forwarding (`[bind:]port:host:hostport`), repeatable.
        #[arg(short = 'L', value_name = "SPEC")]
        forward: Vec<String>,
        /// Optional remote command to execute instead of an interactive shell.
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Print an OpenSSH `~/.ssh/config` block for transparent `ssh`, `rsync`, Ansible, or VS Code usage.
    Config,
}

#[derive(Subcommand)]
pub enum SessionsCommand {
    /// Close one session, by the id `pyle admin sessions` shows.
    Kill { id: SessionId },
}

fn env_name(text: &str) -> Result<EnvName, String> {
    EnvName::new(text)
}

#[cfg(test)]
mod tests;

#[derive(Subcommand)]
pub enum AuditCommand {
    /// Verify a complete session with the trusted raw Ed25519 public key (base64).
    Verify {
        path: std::path::PathBuf,
        #[arg(long)]
        public_key: String,
        /// Write a signed verification report to a new file.
        #[arg(long, requires = "signing_key_file")]
        report: Option<std::path::PathBuf>,
        /// Separate PKCS#8 DER reviewer key.
        #[arg(long, requires = "report")]
        signing_key_file: Option<std::path::PathBuf>,
    },
    /// Verify the reviewer signature and recheck the original journal.
    CheckReport {
        path: std::path::PathBuf,
        report: std::path::PathBuf,
        #[arg(long)]
        public_key: String,
        #[arg(long)]
        reviewer_key: String,
    },
}
