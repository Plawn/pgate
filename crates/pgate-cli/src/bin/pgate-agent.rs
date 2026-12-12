//! Foreground daemon. Its lifetime and allow-list belong to its launcher.
use clap::Parser;
use pgate_client::{PgateClient, broker::Agent, oidc::Demand};
use std::time::Duration;

#[derive(Parser)]
#[command(
    version,
    about = "Run an isolated pgate login and grant local applications access to selected roles"
)]
struct Args {
    #[arg(long, env = "PGATE_SERVER")]
    server: String,
    /// Repeat for each allowed executable, database and role.
    #[arg(long, required = true, value_name = "ABSOLUTE_PATH=DATABASE:ROLE")]
    allow: Vec<String>,
    /// Print the login link on stderr instead of opening a browser.
    #[arg(long)]
    no_browser: bool,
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
    let login = PgateClient::new(&args.server, "agent")?
        .begin_login(Demand::default())
        .await?;
    if args.no_browser {
        eprintln!("{}", login.authorization_url())
    } else {
        open::that(login.authorization_url())?
    }
    let agent = Agent::start(login, grants).await?;
    eprintln!("pgate-agent ready");
    agent
        .run(shutdown(), Duration::from_secs(args.lifetime))
        .await?;
    Ok(())
}
