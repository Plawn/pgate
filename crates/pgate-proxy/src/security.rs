//! Who is calling the control API: a Keycloak access token, validated by r2e
//! against the realm's JWKS (signature, `iss`, `aud`, `exp`, `nbf`), turned
//! into a [`pgate_common::Identity`].
//!
//! The identity comes from the token and from nothing else: no handler reads
//! a user name or a group from the request.

use std::sync::Arc;

use pgate_common::{Acr, Authentication, Identity};
use r2e::prelude::*;
use r2e::r2e_security::openid::extract_string_array;
use r2e::r2e_security::{
    FromValidatedJwtClaims, JwksCache, JwtClaimsValidator, RoleBasedIdentity, SecurityConfig,
    impl_claims_identity_extractor,
};
use serde::Serialize;

use crate::config::PgateSettings;

/// The authenticated caller. `Serialize` only: never built from a body.
#[derive(Clone, Debug, Serialize)]
pub struct PgateIdentity {
    identity: Identity,
    roles: Vec<String>,
    issued_at: u64,
}

impl PgateIdentity {
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The token's `iat` claim (Unix seconds), or `0` when absent (fail-closed
    /// against group withdrawals).
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }
}

impl r2e::Identity for PgateIdentity {
    fn sub(&self) -> &str {
        &self.identity.sub
    }
}

impl RoleBasedIdentity for PgateIdentity {
    fn roles(&self) -> &[String] {
        &self.roles
    }
}

impl<S: BeanLookup + Send + Sync> FromValidatedJwtClaims<S> for PgateIdentity {
    async fn from_jwt_claims(claims: StandardClaims, state: &S) -> Result<Self, HttpError> {
        let settings = state
            .bean_ref::<PgateSettings>()
            .ok_or_else(|| HttpError::internal("configuration unavailable"))?;
        let auth = &settings.auth;

        // Roles of our own client only: a role granted on another client or
        // on the realm gives nothing here.
        let roles = claims.client_roles(&auth.audience).to_vec();
        let is_admin = roles.contains(&auth.admin_role);
        let groups = claims
            .get("groups")
            .map(|value| extract_string_array(value, &[]))
            .unwrap_or_default();
        let username = claims
            .preferred_username
            .clone()
            .unwrap_or_else(|| claims.sub.clone());

        // How and when they logged in, as Keycloak says it; a realm that
        // does not say leaves the databases that ask closed.
        let authentication = Authentication {
            acr: claims.get("acr").and_then(acr),
            at: claims.get("auth_time").and_then(serde_json::Value::as_u64),
        };

        let issued_at = claims
            .get("iat")
            .and_then(serde_json::Value::as_u64)
            .unwrap_or(0);

        let identity = Identity::parse(claims.sub, username, groups)
            .map_err(|e| HttpError::unauthorized(format!("unusable token: {e}")))?;
        Ok(Self {
            identity: identity
                .with_admin(is_admin)
                .with_authentication(authentication),
            roles,
            issued_at,
        })
    }
}

/// The `acr` claim: a text, or a bare number for a level.
fn acr(claim: &serde_json::Value) -> Option<Acr> {
    match claim {
        serde_json::Value::String(text) => Acr::new(text.as_str()).ok(),
        serde_json::Value::Number(level) => Acr::new(level.to_string()).ok(),
        _ => None,
    }
}

impl_claims_identity_extractor!(PgateIdentity);

/// Builds the token validator from `pgate.auth`. Fetches the JWKS once at
/// boot: a wrong issuer URL stops `pgated` instead of failing every request.
#[producer]
pub async fn create_jwt_validator(
    settings: PgateSettings,
) -> Result<Arc<JwtClaimsValidator>, BootError> {
    let auth = &settings.auth;
    if auth.issuer.is_empty() {
        return Err("pgate.auth.issuer is not set (the Keycloak realm URL)".into());
    }
    let mut config =
        SecurityConfig::new(auth.jwks_url(), &auth.issuer, &auth.audience).with_leeway(auth.leeway_secs);
    if auth.allow_insecure_jwks_url {
        config = config.allow_insecure_jwks_url();
    }
    let jwks = JwksCache::new(config.clone())
        .await
        .map_err(|e| format!("cannot load the JWKS from {}: {e}", auth.jwks_url()))?;
    Ok(Arc::new(JwtClaimsValidator::new(Arc::new(jwks), config)))
}

/// The address of the client. When `trust_forwarded_for` is enabled, uses the
/// rightmost entry of `X-Forwarded-For` (appended by the trusted reverse proxy)
/// so a client cannot spoof the address by prepending its own header.
pub fn client_ip(
    trust_forwarded_for: bool,
    headers: &HeaderMap,
    peer: Option<std::net::SocketAddr>,
) -> Option<std::net::IpAddr> {
    let forwarded = trust_forwarded_for
        .then(|| headers.get("x-forwarded-for")?.to_str().ok())
        .flatten()
        .and_then(|value| r2e::parse_forwarded_ip(value.rsplit(',').next()?));
    forwarded.or(peer.map(|addr| addr.ip()))
}
