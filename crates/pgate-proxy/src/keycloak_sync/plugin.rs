//! Starts the follow-up of Keycloak with `pgated`.

use super::metrics::expose_metrics;
use super::*;
use crate::config::PgateSettings;

/// Runs the synchronization next to the two ports, when it is configured.
pub struct KeycloakSyncPlugin;

impl Plugin for KeycloakSyncPlugin {
    type Provided = ();
    type Deps = (PgateSettings, Locks, Sessions);
    type Config = ();
    type Controllers = ();

    async fn build(
        self,
        (settings, locks, sessions): Self::Deps,
        _config: Option<()>,
        ctx: &mut PluginBuildContext,
    ) -> Result<Self::Provided, PluginBuildError> {
        let Some(directory) = KeycloakDirectory::from_settings(&settings)? else {
            tracing::warn!(
                "pgate.keycloak_sync.client_secret is not set: Keycloak is not followed, a user \
                 disabled or taken out of a group there keeps their access until their \
                 certificate expires"
            );
            return Ok(());
        };
        let interval = settings.keycloak_sync.interval();
        let cert_ttl = Duration::from_secs(settings.ca.cert_ttl_secs);
        tracing::info!(
            client_id = %settings.keycloak_sync.client_id,
            ?interval,
            "following Keycloak"
        );
        ctx.on_serve_each_cycle(move |serve| {
            expose_metrics();
            let sync = KeycloakSync::new(directory, locks, sessions, cert_ttl);
            serve.track_named("keycloak sync", sync.run(interval, serve.shutdown_token()));
        });
        Ok(())
    }
}
