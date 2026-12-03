//! The audit trail of a test: fed by the subscriber of the process, so one
//! test per binary may ask for it.

use std::time::Duration;

use pgate_common::api::{AuditEvent, AuditQuery};
use pgate_proxy::audit::{Audit, AuditLayer};
use pgate_proxy::store::Store;
use r2e::r2e_tracing::tracing_subscriber::Registry;
use r2e::r2e_tracing::tracing_subscriber::layer::SubscriberExt;

/// From now on what the process audits is kept, by `test-instance`.
pub fn capture() -> Audit {
    let audit = Audit::new(Store::memory(), true, None, "test-instance");
    let subscriber = Registry::default().with(AuditLayer::into(audit.clone()));
    tracing::subscriber::set_global_default(subscriber).unwrap();
    audit
}

/// The `event`s of the trail, newest first, once there are `count` of them.
pub async fn events(audit: &Audit, event: &str, count: usize) -> Vec<AuditEvent> {
    let query = AuditQuery {
        event: Some(event.into()),
        ..AuditQuery::default()
    };
    for _ in 0..300 {
        let found = audit.search(&query).await.unwrap();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{count} {event} events were expected");
}
