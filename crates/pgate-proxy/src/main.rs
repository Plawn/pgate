// `r2e::app_main!(PgatedApp)` spelled out, with the command line in front:
// `pgated ca init` must work without configuration, Keycloak or a database.
include!("app.rs");

mod cli;

#[r2e::main]
async fn main() {
    cli::dispatch();
    r2e::exit_on_boot_error(r2e::launch!(PgatedApp).await);
}
