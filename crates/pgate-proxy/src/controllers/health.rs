//! `/healthz` and `/readyz`: is this instance alive, is it worth sending
//! somebody to.
//!
//! The two answer different questions and must not be wired to the same
//! thing. An instance that is not ready still serves whoever holds a valid
//! certificate (Keycloak down) or an open session (state store down):
//! restarting it, which is what a failed liveness check does, would only cut
//! those.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use r2e::prelude::*;
use serde::Serialize;

use crate::config::PgateSettings;
use crate::store::Store;

/// How long one dependency gets to answer.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// How long an answer is believed: probes come from every balancer, Keycloak
/// should not hear about each of them.
const FRESH: Duration = Duration::from_secs(5);

#[derive(Serialize, Clone, PartialEq, Eq, Debug)]
pub struct Health {
    /// `ok`, or `unavailable` when a check failed.
    pub status: &'static str,
    /// Each dependency: `ok`, `failed`, or `disabled` when this instance runs
    /// without it.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub checks: BTreeMap<&'static str, &'static str>,
}

/// What `/readyz` looks at: the state store and the keys of Keycloak.
#[derive(Clone)]
pub struct Readiness {
    store: Store,
    jwks_url: String,
    http: reqwest::Client,
    last: Arc<Mutex<Option<(Instant, Health)>>>,
}

impl Readiness {
    pub fn new(store: Store, jwks_url: String) -> Self {
        Self {
            store,
            jwks_url,
            http: reqwest::Client::builder()
                .timeout(CHECK_TIMEOUT)
                .build()
                .unwrap_or_default(),
            last: Arc::default(),
        }
    }

    pub async fn check(&self) -> Health {
        let recent = |last: &Option<(Instant, Health)>| {
            last.as_ref()
                .filter(|(at, _)| at.elapsed() < FRESH)
                .map(|(_, health)| health.clone())
        };
        if let Some(health) = recent(&self.last.lock().unwrap_or_else(|e| e.into_inner())) {
            return health;
        }
        let (store, keycloak) = tokio::join!(self.store(), self.keycloak());
        let checks = BTreeMap::from([("store", store), ("keycloak", keycloak)]);
        let status = if checks.values().any(|check| *check == "failed") {
            "unavailable"
        } else {
            "ok"
        };
        let health = Health { status, checks };
        *self.last.lock().unwrap_or_else(|e| e.into_inner()) = Some((Instant::now(), health.clone()));
        health
    }

    async fn store(&self) -> &'static str {
        if !self.store.is_shared() {
            return "disabled";
        }
        match tokio::time::timeout(CHECK_TIMEOUT, self.store.ping()).await {
            Ok(Ok(())) => "ok",
            _ => "failed",
        }
    }

    /// The keys tokens are verified with: without them nobody logs in.
    async fn keycloak(&self) -> &'static str {
        match self.http.get(&self.jwks_url).send().await {
            Ok(answer) if answer.status().is_success() => "ok",
            _ => "failed",
        }
    }
}

#[producer]
pub async fn create_readiness(store: Store, settings: PgateSettings) -> Readiness {
    Readiness::new(store, settings.auth.jwks_url())
}

/// Unauthenticated: names two dependencies and whether they answer.
#[controller]
pub struct HealthController {
    #[inject]
    readiness: Readiness,
}

#[routes]
impl HealthController {
    /// The process answers. Nothing else is looked at.
    #[get("/healthz")]
    async fn healthz(&self) -> Json<Health> {
        Json(Health {
            status: "ok",
            checks: BTreeMap::new(),
        })
    }

    /// New logins and new connections can be served: `503` otherwise.
    #[get("/readyz")]
    async fn readyz(&self) -> (StatusCode, Json<Health>) {
        let health = self.readiness.check().await;
        let status = if health.status == "ok" {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (status, Json(health))
    }
}
