//! `pyle` — the user-facing CLI. No r2e here: this binary ships to laptops.

mod admin;
mod local_agent;
use pyle_client::callback;
mod cli;
mod commands;
mod db;
mod diagnostics;
use pyle_client::error;
mod exit;
use pyle_client::http;
mod mcp;
use pyle_client::oidc;
mod output;
mod policy;
mod project;
mod query;
#[cfg(test)]
mod reference;
mod resolve;
mod run;
mod ssh;
use pyle_client::session;
use pyle_client::store;
use pyle_client::tunnel;

use std::process::ExitCode;
use std::time::Duration;

use clap::Parser;

use self::admin::requests;
use self::cli::{
    AdminCommand, Cli, Command, DbCommand, RequestCommand, SessionsCommand, SshCommand,
};
use self::output::Format;

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => return exit::usage(error, Format::of_arguments(std::env::args())),
    };
    let format = Format::new(cli.json);
    let outcome = match cli.command {
        Command::Doctor(options) => {
            diagnostics::execute(options, cli.profile, format, diagnostics::Mode::Doctor)
        }
        Command::SupportBundle { checks, output } => diagnostics::execute(
            checks,
            cli.profile,
            format,
            diagnostics::Mode::Bundle(output),
        ),
        _ => run(cli, format).map(|()| ExitCode::SUCCESS),
    };
    match outcome {
        Ok(code) => code,
        Err(error) => exit::report(&error, format),
    }
}

fn run(cli: Cli, format: Format) -> error::Result<()> {
    pyle_client::enterprise::verify_application()?;
    // Started by an agent, maybe before any login: it reads the project and
    // the login at each call, and says what is missing to the agent.
    if let Command::Mcp { project_dir } = &cli.command {
        // The project file is looked for from the current directory, at
        // each call: the server moves there once, before the first.
        if let Some(directory) = project_dir {
            std::env::set_current_dir(directory).map_err(|error| {
                error::fail_as(
                    error::ErrorKind::Usage,
                    format!("--project-dir {}: {error}", directory.display()),
                )
            })?;
        }
        return mcp::serve(cli.profile);
    }
    if let Command::Agent(cmd) = cli.command {
        if cli.profile.is_some() {
            return Err(error::fail(
                "the agent owns a separate session. Omit --profile",
            ));
        }
        return local_agent::execute(cmd, cli.json);
    }
    if let Command::Device(cli::DeviceCommand::Id { server, sub }) = &cli.command {
        #[derive(serde::Serialize)]
        struct Fingerprint {
            id: pyle_common::DeviceId,
        }
        let id = pyle_client::devices::device_id(server, sub)?;
        output::show(
            format,
            || format!("{id}\n"),
            || Fingerprint { id: id.clone() },
        );
        return Ok(());
    }
    if let Command::Audit(action) = &cli.command {
        use cli::AuditCommand;
        let summary = match action {
            AuditCommand::Verify {
                path,
                public_key,
                report: Some(out),
                signing_key_file: Some(key),
            } => pyle_audit::attest(path, public_key, key, out),
            AuditCommand::Verify {
                path, public_key, ..
            } => pyle_audit::verify(path, public_key),
            AuditCommand::CheckReport {
                path,
                report,
                public_key,
                reviewer_key,
            } => pyle_audit::check_report(path, public_key, report, reviewer_key),
        }
        .map_err(|e| error::fail(format!("audit verification failed: {e}")))?;
        output::show(
            format,
            || {
                format!(
                    "Verified session {} ({} frontend frames)\n",
                    summary.session, summary.frames
                )
            },
            || &summary,
        );
        return Ok(());
    }
    if let Command::Policy(action) = cli.command {
        return policy::execute(action, format);
    }
    let context = resolve::Context::load(cli.profile)?;
    // `login` and `status` say themselves what they make of a project whose
    // server has no login; every other command needs the profile.
    let profile = match cli.command {
        Command::Login { .. } | Command::Status => None,
        _ => context.profile_name()?,
    };
    match cli.command {
        Command::Audit(_)
        | Command::Policy(_)
        | Command::Agent(_)
        | Command::Doctor(_)
        | Command::SupportBundle { .. } => unreachable!(),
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
        Command::Mcp { .. } => mcp::serve(context.asked_profile()),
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
        Command::Device(cli::DeviceCommand::Id { .. }) => unreachable!(),
        Command::Device(cli::DeviceCommand::Ls) => admin::devices(profile, format, false, None),
        Command::Admin(AdminCommand::Delegations { revoke, reason }) => {
            let revoke = match (revoke, reason) {
                (Some(id), Some(reason)) => Some(pyle_common::api::RevokeDelegation { id, reason }),
                (None, None) => None,
                _ => {
                    return Err(error::fail_as(
                        error::ErrorKind::Usage,
                        "give both --revoke and --reason",
                    ));
                }
            };
            admin::delegations(profile, format, revoke)
        }
        Command::Admin(AdminCommand::Devices { action }) => {
            admin::devices(profile, format, true, action)
        }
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
            query: pyle_common::api::AuditQuery {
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
        Command::Admin(AdminCommand::Replay {
            session,
            export_cast,
        }) => admin::replay(profile, &session, format == Format::Json, export_cast),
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
            workload_server,
            delegate,
            databases,
            role,
            env,
            env_name,
            command,
        } => {
            let options = run::Options {
                workload_server,
                delegate,
                profile,
                databases,
                role,
                renames: env,
                env_name,
                command,
            };
            run::run(&context, options)
        }
        Command::Ssh(SshCommand::Ls) => ssh::ls(profile, format),
        Command::Ssh(SshCommand::Connect {
            host,
            login,
            forward,
            command,
        }) => ssh::connect(profile, host, login, forward, command),
        Command::Ssh(SshCommand::Config) => ssh::config(profile),
        Command::Explain { database, role } => {
            commands::explain(profile, context.database(database), role, format)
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
            password_stdout,
            native,
        }) => {
            let target = context.target(database, role)?;
            db::proxy(db::ProxyOptions {
                profile,
                database: target.database.value,
                role: target.role.map(|role| role.value),
                bind,
                port,
                allow_remote,
                password_stdout,
                native,
            })
        }
        Command::Db(DbCommand::Query {
            arguments,
            role,
            write,
            timeout,
            limit,
        }) => {
            let (database, sql) = cli::database_and_sql(arguments)?;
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
    database: Option<pyle_common::DatabaseName>,
    role: Option<pyle_common::RoleName>,
) -> error::Result<query::Target> {
    let target = context.target(database, role)?;
    Ok(query::Target {
        profile,
        database: target.database.value,
        role: target.role.map(|role| role.value),
    })
}
