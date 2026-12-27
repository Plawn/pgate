// `r2e::app_main!(PyledApp)` spelled out, with the command line in front:
// `pyled ca init` must work without configuration, Keycloak or a database.
include!("app.rs");

mod cli;

#[r2e::main]
async fn main() {
    cli::dispatch().await;
    r2e::exit_on_boot_error(r2e::launch!(PyledApp).await);
}
