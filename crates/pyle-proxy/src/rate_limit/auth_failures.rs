//! Refused tokens, counted per client address: past the budget, the address
//! gets 429 on `/api/` until its window ends, without its tokens being
//! looked at.
//!
//! An instance learns that an address is over the budget when it counts one
//! of its failures; until then it goes on answering. With N instances an
//! address gets at most `max` + N refusals per window.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use crate::controllers::ErrorBody;
use r2e::http::extract::ConnectInfo;
use r2e::http::{Request, Response};
use r2e::prelude::*;

use super::{MAX_KEYS, RateLimiter, retry_after_secs};
use crate::security::client_ip;

/// Shared by the HTTP layer, installed when the app is assembled, and by the
/// limiter, configured once the state store is there.
#[derive(Clone, Default)]
pub struct AuthFailures {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    limiter: OnceLock<(RateLimiter, bool)>,
    blocked: Mutex<HashMap<IpAddr, Instant>>,
}

impl AuthFailures {
    /// `trust_forwarded_for`: see `api.trust_forwarded_for`.
    pub fn configure(&self, limiter: RateLimiter, trust_forwarded_for: bool) {
        let _ = self.inner.limiter.set((limiter, trust_forwarded_for));
    }

    fn blocked_for(&self, ip: IpAddr, now: Instant) -> Option<Duration> {
        let mut blocked = self.inner.blocked.lock().unwrap_or_else(|e| e.into_inner());
        match blocked
            .get(&ip)
            .map(|until| until.checked_duration_since(now))
        {
            Some(Some(left)) if !left.is_zero() => Some(left),
            Some(_) => {
                blocked.remove(&ip);
                None
            }
            None => None,
        }
    }

    fn block(&self, ip: IpAddr, now: Instant, wait: Duration) {
        let mut blocked = self.inner.blocked.lock().unwrap_or_else(|e| e.into_inner());
        if blocked.len() >= MAX_KEYS && !blocked.contains_key(&ip) {
            blocked.retain(|_, until| *until > now);
            if blocked.len() >= MAX_KEYS
                && let Some(soonest) = blocked
                    .iter()
                    .min_by_key(|(_, until)| **until)
                    .map(|(k, _)| *k)
            {
                blocked.remove(&soonest);
            }
        }
        blocked.insert(ip, now + wait);
    }
}

fn too_many(wait: Duration) -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [("retry-after", retry_after_secs(wait).to_string())],
        Json(ErrorBody {
            error: "too many refused tokens from this address, retry later",
        }),
    )
        .into_response()
}

/// The layer: counts the 401 answers of `/api/` per client address.
pub async fn limit_auth_failures(failures: AuthFailures, request: Request, next: Next) -> Response {
    let Some((limiter, trust_forwarded_for)) = failures.inner.limiter.get() else {
        return next.run(request).await;
    };
    if !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0);
    let Some(ip) = client_ip(*trust_forwarded_for, request.headers(), peer) else {
        return next.run(request).await;
    };
    if let Some(left) = failures.blocked_for(ip, Instant::now()) {
        return too_many(left);
    }
    let response = next.run(request).await;
    if response.status() != StatusCode::UNAUTHORIZED {
        return response;
    }
    let Err(wait) = limiter.try_acquire(&ip.to_string()).await else {
        return response;
    };
    failures.block(ip, Instant::now(), wait);
    tracing::warn!(
        target: "pyle::audit",
        event = "auth_rate_limited",
        client_ip = %ip,
        retry_after_secs = retry_after_secs(wait),
        "too many refused tokens from this address"
    );
    too_many(wait)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_blocked_until_its_window_ends() {
        let failures = AuthFailures::default();
        let ip: IpAddr = "192.0.2.7".parse().unwrap();
        let other: IpAddr = "192.0.2.8".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(failures.blocked_for(ip, t0), None);
        failures.block(ip, t0, Duration::from_secs(30));
        assert_eq!(
            failures.blocked_for(ip, t0 + Duration::from_secs(10)),
            Some(Duration::from_secs(20))
        );
        assert_eq!(failures.blocked_for(other, t0), None);
        assert_eq!(failures.blocked_for(ip, t0 + Duration::from_secs(30)), None);
    }
}
