//! `/healthz` and `/readyz`: is this instance alive, is it worth sending
//! somebody to.
//!
//! The two answer different questions and must not be wired to the same
//! thing. An instance that is not ready still serves whoever holds a valid
//! certificate (Keycloak down) or an open session (state store down):
//! restarting it, which is what a failed liveness check does, would only cut
//! those.

use crate::metrics::METRICS;
use pyle_common::health::{Checks, Liveness, Outcome, ReadinessResponse};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use r2e::prelude::*;
use serde::Deserialize;

use crate::config::PyleSettings;
use crate::locks::Locks;

/// How long one dependency gets to answer.
const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
/// How long an answer is believed: probes come from every balancer, Keycloak
/// should not hear about each of them.
const FRESH: Duration = Duration::from_secs(5);

/// What `/readyz` looks at: the state store and the keys of Keycloak.
#[derive(Clone)]
pub struct Readiness {
    locks: Locks,
    jwks_url: secrecy::SecretString,
    http: reqwest::Client,
    last: Arc<Mutex<Option<(Instant, ReadinessResponse)>>>,
}

impl Readiness {
    pub fn new(locks: Locks, jwks_url: String) -> Self {
        Self {
            locks,
            jwks_url: jwks_url.into(),
            http: reqwest::Client::builder()
                .timeout(CHECK_TIMEOUT)
                .build()
                .unwrap_or_default(),
            last: Arc::default(),
        }
    }

    pub async fn check(&self) -> ReadinessResponse {
        let recent = |last: &Option<(Instant, ReadinessResponse)>| {
            last.as_ref()
                .filter(|(at, _)| at.elapsed() < FRESH)
                .map(|(_, health)| *health)
        };
        // One refresh in flight per instance. Waiting callers reuse its result,
        // including failures. Cancellation drops the async guard.
        let mut last = self.last.lock().await;
        if let Some(health) = recent(&last)
            && (health.checks.store != Outcome::Ok || self.locks.is_fresh())
        {
            return health;
        }
        let (store, keycloak) = tokio::join!(self.store(), self.keycloak());
        let health = ReadinessResponse {
            checks: Checks { store, keycloak },
        };
        let previous = last.as_ref().map(|(_, response)| response.checks);
        for (dependency, current, prior) in [
            ("store", store, previous.map(|p| p.store)),
            ("keycloak", keycloak, previous.map(|p| p.keycloak)),
        ] {
            let outcome = current.as_str();
            METRICS
                .readiness_checks
                .with_label_values(&[dependency, outcome])
                .inc();
            if prior != Some(current) {
                if current == Outcome::Failed {
                    tracing::warn!(dependency, "readiness check failed")
                } else if prior.is_some() {
                    tracing::info!(dependency, outcome, "readiness check recovered")
                }
            }
        }
        *last = Some((Instant::now(), health));
        health
    }

    async fn store(&self) -> Outcome {
        if !self.locks.store().is_shared() {
            return Outcome::Disabled;
        }
        match tokio::time::timeout(CHECK_TIMEOUT, self.locks.store().ping()).await {
            Ok(Ok(())) if self.locks.is_fresh() => Outcome::Ok,
            _ => Outcome::Failed,
        }
    }

    /// The keys tokens are verified with: without them nobody logs in.
    async fn keycloak(&self) -> Outcome {
        match tokio::time::timeout(CHECK_TIMEOUT, self.has_keys()).await {
            Ok(Some(true)) => Outcome::Ok,
            _ => Outcome::Failed,
        }
    }

    // Reject a login page or empty key set returned with HTTP 200.
    // Actual signature verification belongs to the authentication layer.
    async fn has_keys(&self) -> Option<bool> {
        let mut response = self
            .http
            .get(secrecy::ExposeSecret::expose_secret(&self.jwks_url))
            .send()
            .await
            .ok()?
            .error_for_status()
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > 512 * 1024 {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        #[derive(Deserialize)]
        struct Jwks {
            keys: Vec<Key>,
        }
        #[derive(Deserialize)]
        struct Key {
            kty: String,
            #[serde(rename = "use", default = "signing")]
            usage: String,
        }
        fn signing() -> String {
            "sig".into()
        }
        let jwks: Jwks = serde_json::from_slice(&body).ok()?;
        Some(
            jwks.keys
                .iter()
                .any(|key| !key.kty.is_empty() && key.usage == "sig"),
        )
    }
}

#[producer]
pub async fn create_readiness(locks: Locks, settings: PyleSettings) -> Readiness {
    Readiness::new(locks, settings.auth.jwks_url())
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
    async fn healthz(&self) -> Json<Liveness> {
        Json(Liveness::Ok)
    }

    #[get("/readyz")]
    async fn readyz(&self) -> (StatusCode, Json<ReadinessResponse>) {
        let health = self.readiness.check().await;
        let status = if health.checks.ready() {
            StatusCode::OK
        } else {
            StatusCode::SERVICE_UNAVAILABLE
        };
        (status, Json(health))
    }
}
