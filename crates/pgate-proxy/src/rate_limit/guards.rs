//! The budgets counted per identity, as route guards: 429 with
//! `Retry-After` once the caller's budget is spent. They run after
//! authentication and are keyed on the token's `sub`.

use std::time::Duration;

use r2e::prelude::*;

use super::{AuthFailures, RateLimiter, retry_after_secs};
use crate::config::{PgateSettings, RateLimitSettings};
use crate::store::Store;

#[derive(Clone)]
pub struct RateLimiters {
    cert: RateLimiter,
    api: RateLimiter,
}

fn limiter(
    scope: &'static str,
    name: &str,
    settings: &RateLimitSettings,
    store: &Store,
) -> Result<RateLimiter, BootError> {
    if settings.max > 0 && settings.window_secs == 0 {
        return Err(format!("pgate.api.{name}.window_secs must be greater than 0").into());
    }
    Ok(RateLimiter::new(
        scope,
        settings.max,
        Duration::from_secs(settings.window_secs),
        store.clone(),
    ))
}

#[producer]
pub async fn create_rate_limiters(
    settings: PgateSettings,
    store: Store,
    auth_failures: AuthFailures,
) -> Result<RateLimiters, BootError> {
    let api = &settings.api;
    auth_failures.configure(
        limiter(
            "auth_failure",
            "auth_failure_rate_limit",
            &api.auth_failure_rate_limit,
            &store,
        )?,
        api.trust_forwarded_for,
    );
    Ok(RateLimiters {
        cert: limiter("cert", "cert_rate_limit", &api.cert_rate_limit, &store)?,
        api: limiter("api", "rate_limit", &api.rate_limit, &store)?,
    })
}

async fn check<I: Identity>(
    limiter: &RateLimiter,
    ctx: &GuardContext<'_, I>,
    event: &'static str,
    message: &'static str,
) -> Result<(), Rejection> {
    // Never a shared anonymous bucket: no identity, no budget.
    let sub = ctx.identity_sub().ok_or_else(Rejection::unauthenticated)?;
    let Err(wait) = limiter.try_acquire(sub).await else {
        return Ok(());
    };
    let secs = retry_after_secs(wait);
    tracing::warn!(
        target: "pgate::audit",
        event,
        sub,
        retry_after_secs = secs,
        "{message}"
    );
    Err(
        Rejection::new(RejectionKind::RateLimited, message).header(
            HeaderName::from_static("retry-after"),
            HeaderValue::from(secs),
        ),
    )
}

/// Guard of the issuance route.
#[derive(DecoratorBean)]
pub struct CertRateLimit {
    #[inject]
    limiters: RateLimiters,
}

impl<I: Identity> Guard<I> for CertRateLimit {
    async fn check(&self, ctx: &GuardContext<'_, I>) -> Result<(), Rejection> {
        check(
            &self.limiters.cert,
            ctx,
            "cert_rate_limited",
            "too many certificate requests, retry later",
        )
        .await
    }
}

/// Guard of the admin routes and of the list of databases.
#[derive(DecoratorBean)]
pub struct ApiRateLimit {
    #[inject]
    limiters: RateLimiters,
}

impl<I: Identity> Guard<I> for ApiRateLimit {
    async fn check(&self, ctx: &GuardContext<'_, I>) -> Result<(), Rejection> {
        check(
            &self.limiters.api,
            ctx,
            "api_rate_limited",
            "too many requests, retry later",
        )
        .await
    }
}
