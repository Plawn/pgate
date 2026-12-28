// pyled — PostgreSQL access proxy + control API, one r2e application.
//
// Canonical application source: included by `lib.rs` (tests) and by
// `app_main!` in `main.rs` (the binary).

use r2e::prelude::*;
use r2e::r2e_executor::Executor;
use r2e::r2e_prometheus::Prometheus;

pub mod access_requests;
pub mod attestation;
pub mod audit;
pub mod aws;
pub mod ca;
pub mod config;
pub mod console;
pub mod controllers;
pub mod devices;
pub mod directory_sync;
pub mod env;
pub mod kms;
pub mod locks;
pub mod mdm;
pub mod memberships;
pub mod metrics;
mod outbound;
pub mod pem_source;
pub mod pg;
pub mod policy;
pub mod proxy;
pub mod rate_limit;
pub mod recording;
pub mod revocation;
pub mod secrets;
pub mod security;
pub mod sessions;
pub mod ssh;
pub mod store;

use config::RootConfig;
use controllers::admin::AdminController;
use controllers::certs::CertsController;
use controllers::console::ConsoleController;
use controllers::databases::DatabasesController;
use controllers::health::HealthController;
use controllers::info::{InfoController, ProxyController};
use controllers::integrations::IntegrationsController;
use controllers::mdm::MdmController;
use controllers::recordings::RecordingsController;
use controllers::requests::RequestsController;
use controllers::scim::ScimController;
use controllers::ssh::SshController;
use controllers::sync::SyncController;
use env::{AppEnv, setup_env};
use pg::listener::PgListener;

pub struct PyledApp;

impl App for PyledApp {
    type Env = AppEnv;

    async fn setup() -> Result<AppEnv, BootError> {
        setup_env().await
    }

    async fn build(b: AppBuilder, _env: Self::Env) -> Result<impl BootableApp, BootError> {
        let auth_failures = rate_limit::AuthFailures::default();
        let console = console::Console::default();
        let pages = console.clone();
        Ok(b.with_secret_provider(secrets::infisical())
            .with_secret_provider(secrets::http())
            .with_secret_refresh_cooldown(secrets::REFRESH_COOLDOWN)
            .load_config::<RootConfig>()
            // Audit events go to the logs like the rest and, through this
            // layer, to the state store.
            .tracing_layer(audit::AuditLayer::default())
            // Picked up by r2e at `prepare()`: lets the PG listener trigger a
            // graceful shutdown when its port cannot be bound.
            .provide(StopHandle::new())
            // Configured by `CreateRateLimiters`, read by the layer below.
            .provide(auth_failures.clone())
            // Configured by `OpenConsole`, read by the layers below.
            .provide(console.clone())
            .register::<security::CreateJwtValidator>()
            .register::<store::LoadStore>()
            .register::<attestation::LoadAttestation>()
            .register::<mdm::LoadMdmVerifier>()
            .register::<locks::CreateLocks>()
            .register::<sessions::CreateSessions>()
            .register::<access_requests::CreateGrants>()
            .register::<ca::LoadUserCa>()
            .register::<pg::tls::LoadPgTls>()
            .register::<pg::upstream::LoadTargets>()
            .register::<policy::LoadPolicy>()
            .register::<ssh::LoadSshCa>()
            .register::<ssh::LoadSshCatalog>()
            .register::<ssh::LoadSshPolicy>()
            .register::<access_requests::CreateAccessRequests>()
            .register::<rate_limit::CreateRateLimiters>()
            .register::<audit::CreateAudit>()
            .register::<recording::LoadRecordings>()
            .register::<console::OpenConsole>()
            .register::<controllers::health::CreateReadiness>()
            .register::<pg::listener::PairCertificates>()
            .register::<pg::listener::PairTrails>()
            .plugin(Health)
            .plugin(HttpTrace::new())
            .plugin(
                Prometheus::builder()
                    .endpoint("/metrics")
                    .namespace("pyle")
                    .exclude_path("/health")
                    .exclude_path("/metrics")
                    .exclude_path("/healthz")
                    .exclude_path("/readyz")
                    .build(),
            )
            // Shared pool: scheduler ticks and background services. PG sessions
            // run on their own pool, owned by `PgListener`.
            .plugin(Executor)
            .plugin(PgListener)
            .plugin(ssh::SshListener)
            .plugin(directory_sync::DirectorySyncPlugin)
            .plugin(mdm::MdmSyncPlugin)
            .try_build_state()
            .await?
            .with_layer_fn(move |routes| {
                routes
                    .route("/console/", console::index(pages.clone()))
                    .nest("/console", console::routes(pages))
                    .middleware_fn_with_state(console, console::refuse_writes)
                    .middleware_fn_with_state(auth_failures, rate_limit::limit_auth_failures)
            })
            .register_controller::<InfoController>()
            .register_controller::<CertsController>()
            .register_controller::<ConsoleController>()
            .register_controller::<DatabasesController>()
            .register_controller::<ProxyController>()
            .register_controller::<AdminController>()
            .register_controller::<RecordingsController>()
            .register_controller::<RequestsController>()
            .register_controller::<IntegrationsController>()
            .register_controller::<ScimController>()
            .register_controller::<SshController>()
            .register_controller::<SyncController>()
            .register_controller::<MdmController>()
            .register_controller::<HealthController>())
    }
}
