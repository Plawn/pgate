//! External secret providers wired into `pyled` via `r2e-secrets`.
//!
//! Registers `${infisical:...}` (`infisical.*` in `application.yaml`) and the
//! generic HTTP/JSON provider `${http:...}` (`http.*` in `application.yaml`).
//! Both are opt-in: when their YAML section is absent, they resolve to
//! [`DisabledSecretSource`] so existing deployments and tests need no extra
//! keys, while explicit configuration still fails fast on missing fields.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use r2e::config::{
    ConfigError, DisabledSecretSource, SecretProvider, SecretProviderContext, SecretSource,
};
use r2e::secrets::{HttpJsonSecretProvider, InfisicalSecretProvider};

/// Minimum interval between on-demand refreshes of the same secret reference
/// (for instance, when an upstream database rejects a rotated password).
pub const REFRESH_COOLDOWN: Duration = Duration::from_secs(5);

/// Wraps a [`SecretProvider`] so that omitting its configuration section from
/// `application.yaml` disables it cleanly instead of failing boot.
pub struct OptionalSecretProvider<P> {
    config_prefix: &'static str,
    inner: P,
}

impl<P> OptionalSecretProvider<P> {
    pub const fn new(config_prefix: &'static str, inner: P) -> Self {
        Self {
            config_prefix,
            inner,
        }
    }
}

impl<P: SecretProvider> SecretProvider for OptionalSecretProvider<P> {
    fn prefix(&self) -> &str {
        self.inner.prefix()
    }

    fn supports_default(&self) -> bool {
        self.inner.supports_default()
    }

    fn build<'a>(
        self: Box<Self>,
        ctx: SecretProviderContext<'a>,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<dyn SecretSource>, ConfigError>> + Send + 'a>> {
        if !ctx.bootstrap_config.has_prefix(self.config_prefix) {
            return Box::pin(async { Ok(Arc::new(DisabledSecretSource) as Arc<dyn SecretSource>) });
        }
        Box::new(self.inner).build(ctx)
    }
}

/// `${infisical:<key>}` configured under `infisical.*`.
pub fn infisical() -> OptionalSecretProvider<InfisicalSecretProvider> {
    OptionalSecretProvider::new("infisical", InfisicalSecretProvider::default())
}

/// `${http:<key>}` configured under `http.*` (generic HTTP/JSON, Vault KV, …).
pub fn http() -> OptionalSecretProvider<HttpJsonSecretProvider> {
    OptionalSecretProvider::new("http", HttpJsonSecretProvider::default())
}
