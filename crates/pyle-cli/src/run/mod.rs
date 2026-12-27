//! `pyle run [database..] -- <command>`: the command is started with one
//! local tunnel per database, the URL of each in the variable the project
//! file names, and only temporary tunnel passwords in its environment. The tunnels last as long as
//! the command does, and `pyle` ends with its exit code.

mod check;
pub(crate) mod child;
pub(crate) mod env;
pub(crate) mod plan;

use std::net::SocketAddr;

use pyle_common::RoleName;

use self::check::Why;
use self::child::Running;
use self::env::Local;
pub use self::plan::Rename;
use self::plan::{Asked, Opened};
use crate::commands::{human_duration, not_logged_in, selected_profile, unmet_step_up};
use crate::db::{self, Access};
use crate::error::{CliError, ErrorKind, Result, fail, fail_as};
use crate::http::Http;
use crate::project::EnvName;
use crate::resolve::{Context, DATABASE_VARIABLE, ROLE_VARIABLE};
use crate::session as login;
use crate::store::Home;
use crate::tunnel::{self, ApplicationName, Listening, Tunnel};

/// The command line of `pyle run`.
pub struct Options {
    pub profile: Option<String>,
    pub workload_server: Option<String>,
    pub delegate: bool,
    /// Aliases or database names; none for those of the project.
    pub databases: Vec<String>,
    pub role: Option<String>,
    pub renames: Vec<Rename>,
    pub env_name: Option<EnvName>,
    /// The command and its arguments.
    pub command: Vec<String>,
}

pub fn run(context: &Context, options: Options) -> Result<()> {
    let usage = |message: String| fail_as(ErrorKind::Usage, message);
    let variable = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
    let role = options.role.or_else(|| variable(ROLE_VARIABLE));
    let role = role
        .map(|role| RoleName::new(role).map_err(|_| usage("invalid role name".to_owned())))
        .transpose()?;
    let asked = Asked {
        names: options.databases,
        variable: variable(DATABASE_VARIABLE),
        role,
        renames: options.renames,
        env_name: options.env_name,
    };
    let opened = plan::plan(asked, context.project()).map_err(usage)?;

    let (tunnels, remaining) = if options.delegate || options.workload_server.is_some() {
        let (server, token) = if let Some(server) = &options.workload_server {
            use std::io::IsTerminal;
            if std::io::stdin().is_terminal() {
                return Err(usage("pipe one OIDC token into pyle run".into()));
            }
            (
                server.clone(),
                pyle_client::broker::read_workload_token(std::io::stdin().lock())?,
            )
        } else {
            let home = Home::locate()?;
            let (dir, profile) = selected_profile(&home, options.profile)?;
            let mut profile = profile.ok_or_else(not_logged_in)?;
            let token = login::access_token(&Http::new(), &dir, &mut profile)?;
            (profile.server, token)
        };
        let targets = opened
            .iter()
            .map(|o| {
                let role = o.role.clone().ok_or_else(|| {
                    usage(
                        "workload and delegated runs require an explicit role for every database"
                            .into(),
                    )
                })?;
                Ok((o.database.clone(), role))
            })
            .collect::<Result<Vec<_>>>()?;
        let (tunnels, left) =
            pyle_client::broker::workload_tunnels(&server, token, options.delegate, targets)?;
        (tunnels, Some(left))
    } else {
        let reach =
            |o: &Opened| db::access(options.profile.clone(), o.database.clone(), o.role.clone());
        let accesses = opened.iter().map(reach).collect::<Result<Vec<Access>>>()?;
        refuse_closed(options.profile, &opened)?;
        let left = accesses.iter().map(|access| access.remaining).min();
        let tunnels = accesses
            .into_iter()
            .map(|access| Tunnel {
                protocol: access.engine.default_protocol(),
                engine: access.engine,
                profile_server: access.profile.server.clone(),
                subject: access.profile.identity.sub.clone(),
                local_password: None,
                source: access.dir.into(),
                host: access.endpoint.host,
                port: access.endpoint.port,
                database: access.database.into_string(),
                user: access.user,
                application: ApplicationName::cli("run"),
            })
            .collect();
        (tunnels, left)
    };
    let engines: Vec<_> = tunnels.iter().map(|t| t.engine).collect();
    let users: Vec<String> = tunnels.iter().map(|t| t.user.clone()).collect();
    let running = Running::default();
    let runtime = tunnel::runtime()?;
    let listening = runtime.block_on(async {
        child::take_signals(&running)
            .map_err(|e| fail(format!("cannot take the signals of the command: {e}")))?;
        let mut listening = Vec::new();
        for tunnel in tunnels {
            let bind = SocketAddr::from(([127, 0, 0, 1], 0));
            listening.push(Listening::open(tunnel, bind).await?);
        }
        Ok::<_, CliError>(listening)
    })?;

    let locals: Vec<Local<'_>> = opened
        .iter()
        .zip(&users)
        .zip(&listening)
        .zip(engines)
        .map(|(((opened, user), listening), engine)| Local {
            engine,
            opened,
            user,
            port: listening.local().port(),
            password: listening.password(),
        })
        .collect();
    for local in &locals {
        let Opened { label, env, .. } = local.opened;
        eprintln!("pyle: {label} as {} in {env}", local.user);
    }
    if let Some(remaining) = remaining {
        let lasts = human_duration(remaining);
        eprintln!("pyle: new connections are accepted for {lasts}, the time your login lasts");
    }
    let program = options.command.first().cloned().unwrap_or_default();
    let mut command = child::command(&options.command, env::variables(&locals))
        .ok_or_else(|| usage("which command? give it after `--`".to_owned()))?;

    if options.workload_server.is_some() {
        command.stdin(std::process::Stdio::null());
    }

    // The tunnels and the signals, on their thread until the process ends.
    std::thread::spawn(move || {
        runtime.block_on(async {
            for listening in listening {
                tokio::spawn(listening.relay());
            }
            std::future::pending::<()>().await
        })
    });
    let mut child = command
        .spawn()
        .map_err(|e| child::launch_error(&program, &e))?;
    let _ = running.set(child.id());
    let status = child
        .wait()
        .map_err(|e| fail(format!("cannot wait for `{program}`: {e}")))?;
    std::process::exit(child::exit_code(status))
}

/// Refuses to start a command one of whose databases would refuse it. When
/// the control API cannot be asked, the command starts: pyled answers each
/// connection.
fn refuse_closed(profile: Option<String>, opened: &[Opened]) -> Result<()> {
    let home = Home::locate()?;
    let (dir, profile) = selected_profile(&home, profile)?;
    let mut profile = profile.ok_or_else(not_logged_in)?;
    let http = Http::new();
    let databases = login::access_token(&http, &dir, &mut profile)
        .and_then(|token| login::databases(&http, &profile.server, token.expose()));
    let databases = match databases {
        Ok(databases) => databases,
        Err(error) if matches!(error.kind, ErrorKind::Generic | ErrorKind::Unreachable) => {
            eprintln!(
                "pyle: the databases could not be checked before the command starts ({error})"
            );
            return Ok(());
        }
        Err(error) => return Err(error),
    };
    let authentication = &profile.identity.authentication;
    let closed = check::closed(opened, &databases, |database, asked| {
        unmet_step_up(database, asked, authentication)
    });
    let Some(first) = closed.first() else {
        return Ok(());
    };
    let kind = match first.why {
        Why::Denied => ErrorKind::Denied,
        Why::StepUp => ErrorKind::StepUp,
    };
    Err(match closed.as_slice() {
        [only] => CliError::new(kind, format!("nothing was started: {}", only.message)),
        several => {
            let lines: Vec<&str> = several.iter().map(|one| one.message.as_str()).collect();
            let message = format!(
                "nothing was started: {} databases of this run are closed to you",
                several.len()
            );
            let mut error = CliError::new(kind, message);
            error.detail = Some(lines.join("\n"));
            error
        }
    })
}
