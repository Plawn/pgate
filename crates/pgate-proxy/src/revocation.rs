//! Keeps this instance in step with the state store: locks and withdrawals
//! written by any instance reach the sessions held here, within seconds.
//!
//! Two paths lead to the same place. `LISTEN` brings a change the moment it
//! is committed; a timer reads everything again every few seconds, so a lost
//! notification or a dropped connection delays a revocation, never loses it.

use std::sync::Arc;
use std::time::Duration;

use r2e::rt::{self, CancelToken};

use crate::access_requests::Grants;
use crate::locks::Locks;
use crate::pg::cancel::{self, CancelRegistry};
use crate::pg::protocol::CancelKey;
use crate::sessions::{CloseReason, Sessions};
use crate::store::{ACCESS_CHANNEL, CANCEL_CHANNEL, KILL_CHANNEL, LOCKS_CHANNEL};

/// Pause before listening again after the store connection failed.
const RECONNECT_DELAY: Duration = Duration::from_secs(1);

/// Reads the locks, withdrawals and pending kill requests again and closes
/// the sessions they condemn.
pub async fn sync(locks: &Locks, sessions: &Sessions) -> bool {
    let synced = match locks.resync().await {
        Ok(()) => true,
        Err(error) => {
            tracing::warn!(%error, "cannot read the locks from the state store");
            false
        }
    };
    // Even on a failed read: the copy we hold may already name them.
    let closed = sessions.close_locked(locks);
    if closed > 0 {
        tracing::info!(closed, "closing the sessions of locked identities");
    }
    let withdrawn = sessions.close_withdrawn(locks.memberships());
    if withdrawn > 0 {
        tracing::info!(
            closed = withdrawn,
            "closing the sessions of withdrawn groups"
        );
    }
    if let Err(error) = sessions.close_revoked_devices().await {
        tracing::warn!(%error,"cannot check revoked devices");
    }
    match sessions.apply_pending_kills().await {
        Ok(0) => {}
        Ok(killed) => tracing::info!(
            closed = killed,
            "closing sessions requested by an administrator"
        ),
        Err(error) => {
            tracing::warn!(%error, "cannot read pending session kills from the state store");
        }
    }
    synced
}

/// A cancel request that reached another instance: passed on when the
/// session is one of ours, nothing otherwise.
fn cancel_announced(cancels: &CancelRegistry, payload: &str) {
    let Some(key) = CancelKey::from_payload(payload) else {
        tracing::warn!("unreadable cancel request from the state store");
        return;
    };
    if let Some((target, backend)) = cancels.resolve(&key) {
        // Not awaited: a slow target must not hold up the revocations.
        drop(rt::spawn(async move {
            cancel::pass_on(&target, &backend, "another instance").await;
        }));
    }
}

/// Runs until `shutdown`. Without a store there is nothing to follow.
pub async fn run(
    locks: Locks,
    sessions: Sessions,
    grants: Grants,
    cancels: Arc<CancelRegistry>,
    interval: Duration,
    shutdown: CancelToken,
) {
    let store = locks.store().clone();
    if !store.is_shared() {
        return;
    }
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut healthy = true;

    loop {
        let mut listener = tokio::select! {
            _ = shutdown.cancelled() => return,
            listener = store.listen() => listener.ok(),
        };
        // Whatever was announced while nobody listened.
        sync(&locks, &sessions).await;
        grants.sync().await;

        loop {
            let notified = async {
                match listener.as_mut() {
                    Some(listener) => listener.try_recv().await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = ticker.tick() => {
                    let synced = sync(&locks, &sessions).await;
                    // Accesses past their end are marked, the others read again.
                    grants.sync().await;
                    if synced != healthy {
                        healthy = synced;
                        if synced {
                            tracing::info!("state store reachable again");
                        } else {
                            tracing::error!(
                                "state store unreachable: new connections and certificates \
                                 will be refused until it answers"
                            );
                        }
                    }
                    if synced {
                        if let Err(error) = sessions.sync_store().await {
                            tracing::warn!(%error, "cannot refresh the sessions in the state store");
                        }
                        if let Err(error) = store.purge().await {
                            tracing::warn!(%error, "cannot purge the state store");
                        }
                    }
                    if listener.is_none() {
                        break;
                    }
                }
                notification = notified => match notification {
                    Ok(Some(notification)) => match notification.channel() {
                        LOCKS_CHANNEL => {
                            sync(&locks, &sessions).await;
                        }
                        KILL_CHANNEL => {
                            let id = notification.payload();
                            if sessions.contains_local(id)
                                && let Err(error) = sessions.apply_pending_kills().await
                            {
                                tracing::warn!(
                                    %error,
                                    session = %id,
                                    "cannot read pending kill details; closing session immediately"
                                );
                                sessions.close(id, CloseReason::Killed { author: None });
                            }
                        }
                        // An access was approved on another instance.
                        ACCESS_CHANNEL => grants.sync().await,
                        CANCEL_CHANNEL => cancel_announced(&cancels, notification.payload()),
                        _ => {}
                    },
                    // The connection was lost and is back: catch up.
                    Ok(None) => {
                        sync(&locks, &sessions).await;
                        grants.sync().await;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "lost the notifications of the state store");
                        listener = None;
                        tokio::select! {
                            _ = shutdown.cancelled() => return,
                            _ = tokio::time::sleep(RECONNECT_DELAY) => {}
                        }
                        break;
                    }
                },
            }
        }
    }
}
