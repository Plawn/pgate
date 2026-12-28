use crate::{
    error::{Result, fail},
    project::EnvName,
    run::{child, env, plan::Opened},
};
use pyle_client::{
    broker,
    common::{DatabaseName, Protocol, RoleName},
};
use std::io::IsTerminal;

#[derive(clap::Subcommand)]
pub enum Action {
    /// List this executable's grants.
    Ls,
    /// Open a private port for a GUI until Ctrl-C.
    Proxy {
        database: DatabaseName,
        #[arg(long)]
        role: RoleName,
        #[arg(long)]
        native: bool,
    },
    /// Launch a command with one temporary database URL.
    Run {
        database: DatabaseName,
        #[arg(long)]
        role: RoleName,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}
pub fn execute(action: Action, json: bool) -> Result<()> {
    pyle_client::tunnel::runtime()?.block_on(dispatch(action, json))
}
async fn dispatch(action: Action, json: bool) -> Result<()> {
    let access = broker::access().await?;
    let (database, role, command, native) = match action {
        Action::Ls => {
            if json {
                // Keep the private IPC session identifier out of the CLI document.
                #[derive(serde::Serialize)]
                struct Listed {
                    databases: Vec<pyle_common::api::DatabaseAccess>,
                    username: pyle_common::Username,
                    expires: u64,
                    key_store: pyle_client::store::KeyStore,
                    delegated: bool,
                }
                println!(
                    "{}",
                    crate::output::versioned(Listed {
                        databases: access.databases,
                        username: access.username,
                        expires: access.expires,
                        key_store: access.key_store,
                        delegated: access.delegated,
                    })
                );
            } else {
                for db in access.databases {
                    for role in db.roles {
                        println!("{}  {}", db.name, role)
                    }
                }
            }
            return Ok(());
        }
        Action::Proxy {
            database,
            role,
            native,
        } => {
            if json || !std::io::stdout().is_terminal() {
                return Err(fail("agent proxy requires a private terminal"));
            }
            (database, role, None, native)
        }
        Action::Run {
            database,
            role,
            command,
        } => (database, role, Some(command), false),
    };
    let engine = access
        .databases
        .iter()
        .find(|db| db.name == database)
        .ok_or_else(|| fail("database not granted by pyle-agent"))?
        .engine;
    let protocol = native.then_some(Protocol::ClickhouseNative);
    let mut lease = access.connect(&database, &role, protocol).await?;
    let Some(command) = command else {
        println!("{}  {database}  {role}", lease.endpoint());
        println!("Local password: {}", lease.password());
        return tokio::select! {
            result = tokio::signal::ctrl_c() => result.map_err(|e| fail(e.to_string())),
            _ = lease.closed() => Err(fail("agent tunnel closed. Request a new lease to reconnect")),
        };
    };
    let opened = Opened {
        label: database.to_string(),
        database,
        role: Some(role.clone()),
        env: EnvName::new("DATABASE_URL").map_err(fail)?,
        default: true,
    };
    let user = role.to_string();
    let vars = env::variables(&[env::Local {
        opened: &opened,
        user: &user,
        port: lease.endpoint().port(),
        password: lease.password(),
        engine,
    }]);
    let mut cmd = child::command(&command, vars).ok_or_else(|| fail("missing command"))?;
    let running = child::Running::default();
    child::take_signals(&running).map_err(|e| fail(e.to_string()))?;
    let mut process = cmd
        .spawn()
        .map_err(|e| child::launch_error(&command[0], &e))?;
    let _ = running.set(process.id());
    let status = tokio::task::spawn_blocking(move || process.wait())
        .await
        .map_err(|e| fail(e.to_string()))?
        .map_err(|e| fail(e.to_string()))?;
    drop(lease);
    std::process::exit(child::exit_code(status))
}
