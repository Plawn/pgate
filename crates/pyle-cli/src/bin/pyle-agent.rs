//! Foreground daemon. Its lifetime and allow-list belong to its launcher.
use clap::Parser;
use pyle_client::{PyleClient, broker::Agent, oidc::Demand};
use std::time::Duration;

#[derive(Parser)]
#[command(
    version,
    about = "Run an isolated pyle login and grant local applications access to selected roles"
)]
struct Args {
    #[arg(long, env = "PYLE_SERVER", hide_env_values = true)]
    server: String,
    /// Repeat for each allowed executable, database and role.
    #[arg(long, required = true, value_name = "ABSOLUTE_PATH=DATABASE:ROLE")]
    allow: Vec<String>,
    /// Print the login link on stderr instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
    /// Issue a separate read-only PostgreSQL certificate for each lease.
    #[arg(long)]
    delegate: bool,
    /// Require Touch ID or Windows Hello at login and for each delegated lease.
    #[arg(long)]
    require_user_verification: bool,
    /// Close all leases and exit on session lock or loss of the monitor.
    #[arg(long)]
    stop_on_lock: bool,
    /// Maximum lifetime in seconds. Stopping closes every lease.
    #[arg(long,default_value_t=28800,value_parser=clap::value_parser!(u64).range(1..=86400))]
    lifetime: u64,
}
async fn shutdown() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let Ok(mut term) = signal(SignalKind::terminate()) else {
            return;
        };
        tokio::select! { _=term.recv()=>{},_=tokio::signal::ctrl_c()=>{} }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}
#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let grants = args
        .allow
        .iter()
        .map(|arg| arg.parse())
        .collect::<Result<Vec<_>, String>>()?;
    let unlock =
        pyle_client::broker::Unlock::new(args.require_user_verification, args.stop_on_lock).await?;
    let login = PyleClient::new(&args.server, "agent")?
        .begin_login(Demand::default())
        .await?;
    if args.no_browser {
        eprintln!("{}", login.authorization_url())
    } else {
        open::that(login.authorization_url())?
    }
    let agent = Agent::start_with_delegation(login, grants, unlock, args.delegate).await?;
    eprintln!("pyle-agent ready");
    agent
        .run(shutdown(), Duration::from_secs(args.lifetime))
        .await?;
    Ok(())
}
