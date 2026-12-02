//! `pgate` — the user-facing CLI. No r2e here: this binary ships to laptops.

use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "pgate",
    version,
    about = "PostgreSQL access through your SSO identity"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Log in through Keycloak and obtain a short-lived client certificate.
    Login,
    /// Show the current identity and certificate validity.
    Status,
    /// Forget the local certificate and tokens.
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

impl Command {
    /// The task that will implement the command, while the CLI is a skeleton.
    fn pending_task(&self) -> u32 {
        match self {
            Command::Login | Command::Status | Command::Logout => 1581,
            Command::Db(DbCommand::Ls) => 1584,
            Command::Db(DbCommand::Connect { .. } | DbCommand::Proxy { .. }) => 1585,
        }
    }
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    eprintln!(
        "pgate: this command is not implemented yet (task #{})",
        cli.command.pending_task()
    );
    ExitCode::from(2)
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
}
