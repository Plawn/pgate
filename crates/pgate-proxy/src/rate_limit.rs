//! How many certificates one identity may request: `max` per window, counted
//! per `sub`.
//!
//! In memory and per process: N replicas of `pgated` allow up to N × `max`.
//! Enough to stop a looping client or a stolen token from flooding the CA
//! and the audit log; not a quota.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use r2e::prelude::*;

use crate::config::PgateSettings;

/// Above this many tracked identities, finished windows are dropped.
const PRUNE_ABOVE: usize = 4096;

#[derive(Clone)]
pub struct CertRateLimiter {
    max: u64,
    window: Duration,
    windows: Arc<Mutex<HashMap<String, Window>>>,
}

struct Window {
    started: Instant,
    count: u64,
}

impl CertRateLimiter {
    /// `max == 0` disables the limit.
    pub fn new(max: u64, window: Duration) -> Self {
        Self {
            max,
            window,
            windows: Arc::default(),
        }
    }

    /// Counts one request for `sub`. `Err` carries how long to wait.
    pub fn try_acquire(&self, sub: &str, now: Instant) -> Result<(), Duration> {
        if self.max == 0 {
            return Ok(());
        }
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if windows.len() > PRUNE_ABOVE {
            windows.retain(|_, w| now.duration_since(w.started) < self.window);
        }
        let window = windows.entry(sub.to_owned()).or_insert(Window {
            started: now,
            count: 0,
        });
        let elapsed = now.duration_since(window.started);
        if elapsed >= self.window {
            *window = Window {
                started: now,
                count: 0,
            };
        }
        if window.count >= self.max {
            return Err(self.window.saturating_sub(elapsed));
        }
        window.count += 1;
        Ok(())
    }
}

#[producer]
pub async fn create_cert_rate_limiter(settings: PgateSettings) -> Result<CertRateLimiter, BootError> {
    let limit = &settings.api.cert_rate_limit;
    if limit.max > 0 && limit.window_secs == 0 {
        return Err("pgate.api.cert_rate_limit.window_secs must be greater than 0".into());
    }
    Ok(CertRateLimiter::new(
        limit.max,
        Duration::from_secs(limit.window_secs),
    ))
}

/// Guard of the issuance route: 429 with `Retry-After` once the caller's
/// budget is spent. Runs after authentication, keyed on the token's `sub`.
#[derive(DecoratorBean)]
pub struct CertRateLimit {
    #[inject]
    limiter: CertRateLimiter,
}

impl<I: Identity> Guard<I> for CertRateLimit {
    async fn check(&self, ctx: &GuardContext<'_, I>) -> Result<(), Rejection> {
        // Never a shared anonymous bucket: no identity, no certificate.
        let sub = ctx.identity_sub().ok_or_else(Rejection::unauthenticated)?;
        match self.limiter.try_acquire(sub, Instant::now()) {
            Ok(()) => Ok(()),
            Err(wait) => {
                let secs = wait.as_secs().max(1);
                tracing::warn!(
                    target: "pgate::audit",
                    event = "cert_rate_limited",
                    sub,
                    retry_after_secs = secs,
                    "certificate request rate limited"
                );
                Err(Rejection::new(
                    RejectionKind::RateLimited,
                    "too many certificate requests, retry later",
                )
                .header(
                    HeaderName::from_static("retry-after"),
                    HeaderValue::from(secs),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_is_per_identity_and_refills_after_the_window() {
        let limiter = CertRateLimiter::new(2, Duration::from_secs(60));
        let t0 = Instant::now();
        assert!(limiter.try_acquire("alice", t0).is_ok());
        assert!(limiter.try_acquire("alice", t0 + Duration::from_secs(10)).is_ok());
        let wait = limiter
            .try_acquire("alice", t0 + Duration::from_secs(20))
            .unwrap_err();
        assert_eq!(wait, Duration::from_secs(40));
        assert!(limiter.try_acquire("bob", t0 + Duration::from_secs(20)).is_ok());
        assert!(limiter.try_acquire("alice", t0 + Duration::from_secs(60)).is_ok());
    }

    #[test]
    fn zero_disables_the_limit() {
        let limiter = CertRateLimiter::new(0, Duration::ZERO);
        let now = Instant::now();
        for _ in 0..1000 {
            assert!(limiter.try_acquire("alice", now).is_ok());
        }
    }
}
