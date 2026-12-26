//! Background posture synchronization loop for MDM-verified devices,
//! coordinated across replicas via a PostgreSQL distributed lease.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use r2e::prelude::*;

use crate::config::PgateSettings;
use crate::mdm::provider::{DevicePosture, HttpMdmProvider, MdmProvider};
use crate::sessions::Sessions;
use crate::store::Store;

const LEASE: &str = "mdm-sync";

/// Metadata accompanying a posture observation for replay and ordering checks.
#[derive(Clone, Debug, Default)]
pub struct PostureObservation<'a> {
    pub event_id: Option<&'a str>,
    pub observed_at: Option<i64>,
    pub version: Option<i64>,
}

/// Applies a single posture observation to `pgate_mdm_posture` and all devices
/// matching `serial`, closing active sessions immediately if quarantined.
/// Returns `Ok(None)` when the observation was rejected as stale or duplicate.
pub async fn apply_posture(
    store: &Store,
    sessions: &Sessions,
    source: &str,
    serial: &str,
    posture: &DevicePosture,
    obs: PostureObservation<'_>,
) -> Result<Option<(usize, usize)>, crate::store::StoreError> {
    let (status, reason) = match posture {
        DevicePosture::Compliant { .. } => ("compliant", None),
        DevicePosture::NonCompliant { reason } => ("quarantined", Some(reason.as_str())),
        DevicePosture::Unenrolled => ("quarantined", Some("device unenrolled from MDM")),
    };
    let observed_at = obs.observed_at.unwrap_or_else(|| {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0)
    });
    let Some(affected) = store
        .update_device_posture_by_serial(
            serial,
            status,
            reason,
            source,
            observed_at,
            obs.version,
            obs.event_id,
        )
        .await?
    else {
        return Ok(None);
    };

    let mut closed = 0;
    if status == "quarantined" {
        for device_id in &affected {
            closed += sessions.close_device(device_id, None);
        }
        tracing::warn!(
            target: "pgate::audit",
            event = "device_quarantined",
            source,
            mdm_serial = serial,
            devices = affected.len(),
            sessions_closed = closed,
            reason = reason.unwrap_or("non-compliant"),
            "MDM device quarantined"
        );
    } else {
        tracing::info!(
            target: "pgate::audit",
            event = "device_posture_compliant",
            source,
            mdm_serial = serial,
            devices = affected.len(),
            "MDM device posture compliant"
        );
    }
    Ok(Some((affected.len(), closed)))
}

/// Runs one polling cycle over all recently active MDM-verified devices,
/// acquiring the distributed lease when backed by PostgreSQL.
pub async fn sync_once<P: MdmProvider>(
    provider: &P,
    store: &Store,
    sessions: &Sessions,
    lease_ttl: Duration,
) -> Result<usize, crate::store::StoreError> {
    if store.is_shared()
        && !store
            .hold_lease(LEASE, sessions.instance(), lease_ttl)
            .await?
    {
        return Ok(0);
    }
    let serials = store.active_mdm_serials().await?;
    let mut checked = 0;
    for serial in serials {
        match provider.check_device(&serial).await {
            Ok(posture) => {
                if let Err(err) = apply_posture(
                    store,
                    sessions,
                    provider.name(),
                    &serial,
                    &posture,
                    PostureObservation::default(),
                )
                .await
                {
                    tracing::warn!(error = %err, serial, "failed to persist MDM posture");
                }
                checked += 1;
            }
            Err(err) => {
                // Fail-safe: never quarantine on a transient MDM outage.
                tracing::warn!(
                    provider = provider.name(),
                    serial,
                    error = %err,
                    "MDM posture check failed"
                );
            }
        }
    }
    Ok(checked)
}

/// r2e plugin that starts the periodic MDM posture sync when `pgate.devices.mdm.provider`
/// is configured.
pub struct MdmSyncPlugin;

impl Plugin for MdmSyncPlugin {
    type Provided = ();
    type Deps = (PgateSettings, Store, Sessions);
    type Config = ();
    type Controllers = ();

    async fn build(
        self,
        (settings, store, sessions): Self::Deps,
        _config: Option<()>,
        ctx: &mut PluginBuildContext,
    ) -> Result<Self::Provided, PluginBuildError> {
        let Some(provider_cfg) = settings.devices.mdm.provider.clone() else {
            return Ok(());
        };
        if !settings.devices.enabled() {
            return Ok(());
        }
        let interval = Duration::from_secs(provider_cfg.interval_secs);
        let lease_ttl = interval.saturating_mul(2).max(Duration::from_secs(30));
        let provider = HttpMdmProvider::new(provider_cfg)
            .map_err(|e| PluginBuildError::from(format!("MDM provider: {e}")))?;

        tracing::info!(
            provider = provider.name(),
            interval_secs = interval.as_secs(),
            "MDM posture sync enabled"
        );

        ctx.on_serve_each_cycle(move |serve| {
            let shutdown = serve.shutdown_token();
            serve.track_named("mdm posture sync", async move {
                let mut ticker = tokio::time::interval(interval);
                loop {
                    tokio::select! {
                        _ = shutdown.cancelled() => break,
                        _ = ticker.tick() => {
                            if let Err(err) = sync_once(&provider, &store, &sessions, lease_ttl).await {
                                tracing::warn!(error = %err, "MDM posture sync cycle failed");
                            }
                        }
                    }
                }
            });
        });
        Ok(())
    }
}
