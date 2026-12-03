//! The loop: a cycle every interval, on the instance that holds the lease.

use super::metrics::METRICS;
use super::*;

impl<D: Directory> KeycloakSync<D> {
    /// Runs a cycle every `interval`, until `shutdown`.
    pub async fn run(self, interval: Duration, shutdown: CancelToken) {
        let store = self.locks.store().clone();
        let metrics = &*METRICS;
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut healthy = true;

        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {}
            }
            if store.is_shared() {
                // Kept for two cycles: the instance that asks goes on
                // asking, and is replaced within three intervals of its
                // last cycle when it stops.
                let lease = store.hold_lease(LEASE, self.sessions.instance(), interval * 2);
                match lease.await {
                    Ok(true) => {}
                    Ok(false) => {
                        // Another instance asks; nothing here to be down.
                        metrics.up.set(1);
                        healthy = true;
                        continue;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "cannot take the Keycloak synchronization lease");
                        continue;
                    }
                }
            }
            match self.cycle().await {
                Ok(report) => {
                    metrics.up.set(1);
                    metrics.last_success.set(unix_now() as i64);
                    if !healthy {
                        tracing::info!("Keycloak is followed again");
                    }
                    healthy = true;
                    if report.changed() {
                        tracing::info!(?report, "Keycloak synchronization applied changes");
                    } else {
                        tracing::debug!(?report, "Keycloak synchronization: nothing to do");
                    }
                }
                Err(error) => {
                    metrics.up.set(0);
                    metrics.failures.inc();
                    if healthy {
                        tracing::error!(
                            %error,
                            "cannot follow Keycloak: users disabled or taken out of a group \
                             there keep their access until it answers again, or until their \
                             certificate expires"
                        );
                    } else {
                        tracing::debug!(%error, "Keycloak synchronization still failing");
                    }
                    healthy = false;
                }
            }
        }
    }
}
