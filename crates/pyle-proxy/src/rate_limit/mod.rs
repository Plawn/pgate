//! Request budgets of the control API: `max` per window, per key.
//!
//! - certificates, per identity (`api.cert_rate_limit`);
//! - the admin routes and the list of databases, per identity
//!   (`api.rate_limit`);
//! - refused tokens, per client address (`api.auth_failure_rate_limit`).
//!
//! With a state store the windows are counted there: the limit holds
//! whatever the number of instances. Without one, or while it cannot be
//! reached, each instance counts in memory.

mod auth_failures;
mod guards;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub use auth_failures::{AuthFailures, limit_auth_failures};
pub use guards::{ApiRateLimit, CertRateLimit, CreateRateLimiters, RateLimiters};

use crate::store::Store;

/// Hard upper bound on tracked in-memory keys to prevent unbounded growth.
const MAX_KEYS: usize = 8192;

#[derive(Clone)]
pub struct RateLimiter {
    scope: &'static str,
    max: u64,
    window: Duration,
    store: Store,
    windows: Arc<Mutex<HashMap<String, Window>>>,
}

struct Window {
    started: Instant,
    count: u64,
}

impl RateLimiter {
    /// `max == 0` disables the limit. `scope` names the budget in the store.
    pub fn new(scope: &'static str, max: u64, window: Duration, store: Store) -> Self {
        Self {
            scope,
            max,
            window,
            store,
            windows: Arc::default(),
        }
    }

    /// Counts one request for `key`. `Err` carries how long to wait.
    pub async fn try_acquire(&self, key: &str) -> Result<(), Duration> {
        if self.max == 0 {
            return Ok(());
        }
        if self.store.is_shared() {
            match self.store.rate_hit(self.scope, key, self.window).await {
                Ok((count, _)) if count <= self.max => return Ok(()),
                Ok((_, left)) => return Err(left),
                Err(error) => tracing::warn!(
                    scope = self.scope,
                    %error,
                    "state store unreachable: rate limit counted by this instance alone"
                ),
            }
        }
        self.try_acquire_local(key, Instant::now())
    }

    /// The in-memory count, for one instance.
    pub fn try_acquire_local(&self, key: &str, now: Instant) -> Result<(), Duration> {
        if self.max == 0 {
            return Ok(());
        }
        let mut windows = self.windows.lock().unwrap_or_else(|e| e.into_inner());
        if windows.len() >= MAX_KEYS && !windows.contains_key(key) {
            windows.retain(|_, w| now.duration_since(w.started) < self.window);
            if windows.len() >= MAX_KEYS
                && let Some(oldest) = windows
                    .iter()
                    .min_by_key(|(_, w)| w.started)
                    .map(|(k, _)| k.clone())
            {
                windows.remove(&oldest);
            }
        }
        let window = windows.entry(key.to_owned()).or_insert(Window {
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

/// Whole seconds for `Retry-After`, never 0.
pub(crate) fn retry_after_secs(wait: Duration) -> u64 {
    wait.as_secs_f64().ceil().max(1.0) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limiter(max: u64, window: Duration) -> RateLimiter {
        RateLimiter::new("test", max, window, Store::memory())
    }

    #[test]
    fn budget_is_per_key_and_refills_after_the_window() {
        let limiter = limiter(2, Duration::from_secs(60));
        let t0 = Instant::now();
        let at = |secs| t0 + Duration::from_secs(secs);
        assert!(limiter.try_acquire_local("alice", t0).is_ok());
        assert!(limiter.try_acquire_local("alice", at(10)).is_ok());
        let wait = limiter.try_acquire_local("alice", at(20)).unwrap_err();
        assert_eq!(wait, Duration::from_secs(40));
        assert!(limiter.try_acquire_local("bob", at(20)).is_ok());
        assert!(limiter.try_acquire_local("alice", at(60)).is_ok());
    }

    #[test]
    fn zero_disables_the_limit() {
        let limiter = limiter(0, Duration::ZERO);
        let now = Instant::now();
        for _ in 0..1000 {
            assert!(limiter.try_acquire_local("alice", now).is_ok());
        }
    }

    #[test]
    fn retry_after_is_rounded_up() {
        assert_eq!(retry_after_secs(Duration::from_millis(10)), 1);
        assert_eq!(retry_after_secs(Duration::from_millis(1500)), 2);
    }
}
