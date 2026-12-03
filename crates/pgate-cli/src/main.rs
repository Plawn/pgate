//! `pgate` — the user-facing CLI. No r2e here: this binary ships to laptops.

mod admin;
mod callback;
mod cli;
mod commands;
mod db;
mod error;
mod http;
mod oidc;
mod session;
mod store;
mod tunnel;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use self::admin::requests;
use self::cli::{AdminCommand, Cli, Command, DbCommand, RequestCommand, SessionsCommand};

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
        Command::Admin(AdminCommand::Replay { session, json }) => {
            admin::replay(cli.profile, &session, json)
        }
        Command::Admin(AdminCommand::Sessions {
            action: Some(SessionsCommand::Kill { id }),
        }) => admin::kill(cli.profile, id),
        Command::Request(RequestCommand::Create {
            database,
            role,
            reason,
            ttl,
        }) => requests::create(requests::CreateOptions {
            profile: cli.profile,
            database,
            role,
            reason,
            ttl_secs: ttl,
        }),
        Command::Request(RequestCommand::Ls) => requests::mine(cli.profile),
        Command::Admin(AdminCommand::Requests { all }) => requests::to_answer(cli.profile, all),
        Command::Admin(AdminCommand::Approve { id }) => requests::approve(cli.profile, id),
        Command::Admin(AdminCommand::Deny { id, reason }) => {
            requests::deny(cli.profile, id, reason)
        }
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
