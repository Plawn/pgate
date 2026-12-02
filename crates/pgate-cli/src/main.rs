//! `pgate` — the user-facing CLI. No r2e here: this binary ships to laptops.

mod callback;
mod commands;
mod error;
mod http;
mod oidc;
mod session;
mod store;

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
}

#[derive(Subcommand)]
enum DbCommand {
    /// List the databases and roles you may use.
    Ls,
    /// Open psql on a database.
    Connect { database: String },
    /// Open a local tunnel for other clients (DBeaver, DataGrip, apps).
    Proxy {
        database: String,
        #[arg(long, default_value_t = 5433)]
        port: u16,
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
        Command::Db(command) => {
            let task = match command {
                DbCommand::Ls => 1584,
                DbCommand::Connect { .. } | DbCommand::Proxy { .. } => 1585,
            };
            eprintln!("pgate: this command is not implemented yet (task #{task})");
            return ExitCode::from(2);
        }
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
            Command::Db(DbCommand::Proxy { database, port }) => {
                assert_eq!(database, "analytics");
                assert_eq!(port, 5433);
            }
            _ => panic!("expected `db proxy`"),
        }
    }

    #[test]
    fn device_and_no_browser_are_exclusive() {
        assert!(Cli::try_parse_from(["pgate", "login", "--device", "--no-browser"]).is_err());
        assert!(Cli::try_parse_from(["pgate", "--profile", "prod", "login", "--device"]).is_ok());
    }
}
