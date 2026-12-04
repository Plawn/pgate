//! `pgate` — the user-facing CLI. No r2e here: this binary ships to laptops.

mod admin;
mod callback;
mod cli;
mod commands;
mod db;
mod error;
mod exit;
mod http;
mod oidc;
mod output;
mod project;
mod query;
mod resolve;
mod run;
mod session;
mod store;
mod tunnel;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use self::admin::requests;
use self::cli::{AdminCommand, Cli, Command, DbCommand, RequestCommand, SessionsCommand};
use self::output::Format;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return exit::usage(error, Format::of_arguments(std::env::args())),
    };
    let format = Format::new(cli.json);
    match run(cli, format) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => exit::report(&error, format),
    }
}

fn run(cli: Cli, format: Format) -> error::Result<()> {
    let context = resolve::Context::load(cli.profile)?;
    // `login` and `status` say themselves what they make of a project whose
    // server has no login; every other command needs the profile.
    let profile = match cli.command {
        Command::Login { .. } | Command::Status => None,
        _ => context.profile_name()?,
    };
    match cli.command {
        Command::Login {
            server,
            device,
            no_browser,
            force,
            step_up,
            timeout,
        } => {
            let options = commands::LoginOptions {
                server,
                profile: context.asked_profile(),
                device,
                no_browser,
                force,
                timeout: Duration::from_secs(timeout),
                project: context.found().cloned(),
            };
            match step_up {
                Some(database) => commands::step_up(options, context.database(database)),
                None => commands::login(options),
            }
        }
        Command::Status => commands::status(&context, format),
        Command::Logout => commands::logout(profile),
        Command::Admin(AdminCommand::Lock {
            user,
            reason,
            ttl,
            sub,
        }) => admin::lock_target(&user, sub).and_then(|target| {
            admin::lock(admin::LockOptions {
                profile,
                target,
                reason,
                ttl_secs: ttl,
            })
        }),
        Command::Admin(AdminCommand::Unlock { user }) => admin::unlock(profile, user),
        Command::Admin(AdminCommand::Locks) => admin::locks(profile, format),
        Command::Admin(AdminCommand::Sessions { action: None }) => admin::sessions(profile, format),
        Command::Admin(AdminCommand::Audit {
            user,
            sub,
            event,
            database,
            session,
            since,
            limit,
        }) => admin::audit(admin::AuditOptions {
            profile,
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
            format,
        }),
        Command::Admin(AdminCommand::Replay { session }) => {
            admin::replay(profile, &session, format == Format::Json)
        }
        Command::Admin(AdminCommand::Sessions {
            action: Some(SessionsCommand::Kill { id }),
        }) => admin::kill(profile, id),
        Command::Request(RequestCommand::Create {
            database,
            role,
            reason,
            ttl,
        }) => requests::create(requests::CreateOptions {
            profile,
            database: context.database(database),
            role,
            reason,
            ttl_secs: ttl,
            format,
        }),
        Command::Request(RequestCommand::Ls) => requests::mine(profile, format),
        Command::Admin(AdminCommand::Requests { all }) => requests::to_answer(profile, all, format),
        Command::Admin(AdminCommand::Approve { id }) => requests::approve(profile, id),
        Command::Admin(AdminCommand::Deny { id, reason }) => requests::deny(profile, id, reason),
        Command::Run {
            databases,
            role,
            env,
            env_name,
            command,
        } => {
            let options = run::Options {
                profile,
                databases,
                role,
                renames: env,
                env_name,
                command,
            };
            run::run(&context, options)
        }
        Command::Db(DbCommand::Ls) => commands::db_ls(profile, format),
        Command::Db(DbCommand::Connect {
            database,
            role,
            psql_args,
        }) => {
            let target = context.target(database, role)?;
            let (database, role) = (target.database.value, target.role.map(|role| role.value));
            // A database that asks for more than the login has: better now
            // than as a refusal psql shows.
            commands::before_connect(profile.clone(), &database)
                .and_then(|()| db::connect(profile, database, role, psql_args))
        }
        Command::Db(DbCommand::Env { database, role }) => {
            let target = context.target(database, role)?;
            let role = target.role.map(|role| role.value);
            db::env(profile, target.database.value, role)
        }
        Command::Db(DbCommand::Proxy {
            database,
            role,
            port,
            bind,
            allow_remote,
        }) => {
            let target = context.target(database, role)?;
            db::proxy(db::ProxyOptions {
                profile,
                database: target.database.value,
                role: target.role.map(|role| role.value),
                bind,
                port,
                allow_remote,
            })
        }
        Command::Db(DbCommand::Query {
            arguments,
            role,
            write,
            timeout,
            limit,
        }) => {
            let (database, sql) = cli::database_and_sql(arguments);
            let limits = query::Limits {
                mode: if write {
                    query::Mode::Write
                } else {
                    query::Mode::ReadOnly
                },
                timeout: Duration::from_secs(timeout.get()),
                rows: limit,
            };
            let target = query_target(&context, profile, database, role)?;
            query::query(target, &sql, limits, format)
        }
        Command::Db(DbCommand::Schema {
            database,
            table,
            role,
        }) => {
            let target = query_target(&context, profile, database, role)?;
            query::schema(target, table.as_deref(), format)
        }
    }
}

fn query_target(
    context: &resolve::Context,
    profile: Option<String>,
    database: Option<String>,
    role: Option<String>,
) -> error::Result<query::Target> {
    let target = context.target(database, role)?;
    Ok(query::Target {
        profile,
        database: target.database.value,
        role: target.role.map(|role| role.value),
    })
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
                assert_eq!(database.as_deref(), Some("analytics"));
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
                assert_eq!(database.as_deref(), Some("demo"));
                assert_eq!(role.as_deref(), Some("demo_ro"));
                assert_eq!(psql_args, ["-c", "select 1"]);
            }
            _ => panic!("expected `db connect`"),
        }
    }

    #[test]
    fn a_step_up_names_its_database() {
        let cli = Cli::parse_from(["pgate", "login", "--step-up", "billing", "--device"]);
        match cli.command {
            Command::Login { step_up, .. } => assert_eq!(step_up.unwrap(), "billing"),
            _ => panic!("expected `login`"),
        }
        assert!(Cli::try_parse_from(["pgate", "login", "--step-up"]).is_err());
        assert!(Cli::try_parse_from(["pgate", "login", "--step-up", ""]).is_err());
    }

    #[test]
    fn device_and_no_browser_are_exclusive() {
        assert!(Cli::try_parse_from(["pgate", "login", "--device", "--no-browser"]).is_err());
        assert!(Cli::try_parse_from(["pgate", "--profile", "prod", "login", "--device"]).is_ok());
    }
}
