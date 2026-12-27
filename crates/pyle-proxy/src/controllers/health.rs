//! `/healthz` and `/readyz`: is this instance alive, is it worth sending
//! somebody to.
//!
//! The two answer different questions and must not be wired to the same
//! thing. An instance that is not ready still serves whoever holds a valid
//! certificate (Keycloak down) or an open session (state store down):
//! restarting it, which is what a failed liveness check does, would only cut
//! those.

use crate::metrics::METRICS;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

use r2e::prelude::*;
use serde::Serialize;

use crate::config::PyleSettings;
use crate::locks::Locks;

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
    locks: Locks,
    jwks_url: secrecy::SecretString,
    http: reqwest::Client,
    last: Arc<Mutex<Option<(Instant, Health)>>>,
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

    pub async fn check(&self) -> Health {
        let recent = |last: &Option<(Instant, Health)>| {
            last.as_ref()
                .filter(|(at, _)| at.elapsed() < FRESH)
                .map(|(_, health)| health.clone())
        };
        // One refresh in flight per instance. Waiting callers reuse its result,
        // including failures. Cancellation drops the async guard.
        let mut last = self.last.lock().await;
        if let Some(health) = recent(&last)
            && (health.checks.get("store") != Some(&"ok") || self.locks.is_fresh())
        {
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
        for (&dependency, &outcome) in &health.checks {
            METRICS
                .readiness_checks
                .with_label_values(&[dependency, outcome])
                .inc();
            if last
                .as_ref()
                .and_then(|(_, prev)| prev.checks.get(dependency))
                .copied()
                != Some(outcome)
            {
                if outcome == "failed" {
                    tracing::warn!(dependency, "readiness check failed")
                } else if last.is_some() {
                    tracing::info!(dependency, outcome, "readiness check recovered")
                }
            }
        }
        *last = Some((Instant::now(), health.clone()));
        health
    }

    async fn store(&self) -> &'static str {
        if !self.locks.store().is_shared() {
            return "disabled";
        }
        match tokio::time::timeout(CHECK_TIMEOUT, self.locks.store().ping()).await {
            Ok(Ok(())) if self.locks.is_fresh() => "ok",
            _ => "failed",
        }
    }

    /// The keys tokens are verified with: without them nobody logs in.
    async fn keycloak(&self) -> &'static str {
        match tokio::time::timeout(CHECK_TIMEOUT, self.has_keys()).await {
            Ok(Some(true)) => "ok",
            _ => "failed",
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
        let jwks: serde_json::Value = serde_json::from_slice(&body).ok()?;
        Some(jwks.get("keys")?.as_array()?.iter().any(|key| {
            key.get("kty")
                .and_then(|v| v.as_str())
                .is_some_and(|k| !k.is_empty())
                && key.get("use").is_none_or(|u| u == "sig")
        }))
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
