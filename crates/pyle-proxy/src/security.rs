//! Who is calling the control API: a Keycloak access token, validated by r2e
//! against the realm's JWKS (signature, `iss`, `aud`, `exp`, `nbf`), turned
//! into a [`pyle_common::Identity`].
//!
//! The identity comes from the token and from nothing else: no handler reads
//! a user name or a group from the request.

mod workload;
use std::sync::Arc;
pub use workload::Workload;

use pyle_common::{Acr, Authentication, Identity};
use r2e::prelude::*;
use r2e::r2e_security::openid::extract_string_array;
use r2e::r2e_security::{
    FromValidatedJwtClaims, JwksCache, JwtClaimsValidator, RoleBasedIdentity, SecurityConfig,
    impl_claims_identity_extractor,
};
use serde::Serialize;

use crate::config::PyleSettings;

/// The authenticated caller. `Serialize` only: never built from a body.
#[derive(Clone, Debug, Serialize)]
pub struct PyleIdentity {
    identity: Identity,
    #[serde(skip)]
    pub(crate) job: Option<workload::Job>,
    #[serde(skip)]
    pub(crate) console: Option<crate::console::Permissions>,
    roles: Vec<String>,
    issued_at: u64,
    #[serde(skip)]
    pub(crate) token_expiry: Option<u64>,
    /// True when admin privileges came directly from a client role (not solely
    /// from an OIDC group that can be withdrawn mid-token).
    admin_from_role: bool,
    /// Configured OIDC `admin_groups` (used to recompute admin status after
    /// group withdrawals).
    #[serde(skip)]
    admin_groups: Vec<String>,
}

impl PyleIdentity {
    pub(crate) fn check_action(
        &self,
        locks: &crate::locks::Locks,
        action: crate::console::Action,
    ) -> Result<(), HttpError> {
        if self.job.is_some() {
            return Err(HttpError::forbidden(
                "workloads cannot manage requests or sessions",
            ));
        }
        if let Some(permissions) = &self.console {
            permissions.require(self, locks, action)?;
        }
        Ok(())
    }

    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// The token's `iat` claim (Unix seconds), or `0` when absent (fail-closed
    /// against group withdrawals).
    pub fn issued_at(&self) -> u64 {
        self.issued_at
    }

    /// Re-evaluates admin privileges after applying active group withdrawals so
    /// a revoked `admin_groups` member loses admin rights immediately even while
    /// their JWT is still unexpired.
    pub fn is_admin_effective(&self, locks: &crate::locks::Locks) -> bool {
        if !self.identity.is_admin {
            return false;
        }
        if self.admin_from_role {
            return true;
        }
        let (current, _) = locks.memberships().current(&self.identity, self.issued_at);
        current
            .groups
            .iter()
            .any(|g| self.admin_groups.iter().any(|a| a == g.as_str()))
    }
}

impl r2e::Identity for PyleIdentity {
    fn sub(&self) -> &str {
        &self.identity.sub
    }
}

impl RoleBasedIdentity for PyleIdentity {
    fn roles(&self) -> &[String] {
        &self.roles
    }
}

impl<S: BeanLookup + Send + Sync> FromValidatedJwtClaims<S> for PyleIdentity {
    async fn from_jwt_claims(claims: StandardClaims, state: &S) -> Result<Self, HttpError> {
        let settings = state
            .bean_ref::<PyleSettings>()
            .ok_or_else(|| HttpError::internal("configuration unavailable"))?;
        let permissions = crate::console::Permissions::for_client(
            &settings.console,
            claims.get("azp").and_then(serde_json::Value::as_str),
            claims.client_roles(&settings.auth.audience),
        );
        let mut user = Self::from_claims_with_settings(claims, &settings.auth)?;
        user.console = permissions;
        Ok(user)
    }
}

impl PyleIdentity {
    pub(crate) fn from_claims_with_settings(
        claims: StandardClaims,
        auth: &crate::config::AuthSettings,
    ) -> Result<Self, HttpError> {
        if let Some(config) = &auth.workload {
            return config.authenticate(&claims, workload::now());
        }
        // Roles of our own client (Keycloak) plus group-based admin mapping (Okta, Entra ID, etc.).
        let mut roles = claims.client_roles(&auth.audience).to_vec();
        let groups = extract_groups(&claims, &auth.groups_claim);
        let admin_from_role = roles.contains(&auth.admin_role);
        let admin_from_group =
            !auth.admin_groups.is_empty() && groups.iter().any(|g| auth.admin_groups.contains(g));
        let is_admin = admin_from_role || admin_from_group;
        if is_admin && !roles.contains(&auth.admin_role) {
            roles.push(auth.admin_role.clone());
        }

        let username = extract_username(&claims, &auth.username_claim);

        // How and when they logged in; an IdP that does not emit `acr`/`auth_time`
        // leaves step-up databases closed.
        let authentication = Authentication {
            acr: claims.get("acr").and_then(acr),
            at: extract_u64_claim(&claims, "auth_time"),
        };

        let issued_at = extract_u64_claim(&claims, "iat").unwrap_or(0);

        let identity = Identity::parse(claims.sub, username, groups)
            .map_err(|e| HttpError::unauthorized(format!("unusable token: {e}")))?;
        Ok(Self {
            token_expiry: claims.exp,
            job: None,
            console: None,
            identity: identity
                .with_admin(is_admin)
                .with_authentication(authentication),
            roles,
            issued_at,
            admin_from_role,
            admin_groups: auth.admin_groups.clone(),
        })
    }
}

fn extract_u64_claim(claims: &StandardClaims, name: &str) -> Option<u64> {
    if let Some(v) = claims.get(name).and_then(serde_json::Value::as_u64) {
        return Some(v);
    }
    serde_json::to_value(claims)
        .ok()
        .and_then(|all| all.get(name).and_then(serde_json::Value::as_u64))
}

/// Extracts groups from a top-level or dotted claim path (e.g. `"groups"`,
/// `"roles"`, or `"realm_access.roles"`), covering both `StandardClaims`
/// typed fields and extra claims.
fn extract_groups(claims: &StandardClaims, path: &str) -> Vec<String> {
    let mut parts = path.split('.');
    let Some(first) = parts.next() else {
        return Vec::new();
    };
    let rest: Vec<&str> = parts.collect();
    if let Some(root) = claims.get(first) {
        return extract_string_array(root, &rest);
    }
    if let Ok(all) = serde_json::to_value(claims)
        && let Some(root) = all.get(first)
    {
        return extract_string_array(root, &rest);
    }
    Vec::new()
}

fn extract_username(claims: &StandardClaims, claim_name: &str) -> String {
    if claim_name == "preferred_username"
        && let Some(u) = &claims.preferred_username
    {
        return u.clone();
    }
    if claim_name == "email"
        && let Some(e) = &claims.email
    {
        return e.clone();
    }
    if let Some(value) = claims.get(claim_name).and_then(serde_json::Value::as_str)
        && !value.is_empty()
    {
        return value.to_owned();
    }
    claims
        .preferred_username
        .clone()
        .or_else(|| claims.email.clone())
        .unwrap_or_else(|| claims.sub.clone())
}

/// The `acr` claim: a text, or a bare number for a level.
fn acr(claim: &serde_json::Value) -> Option<Acr> {
    match claim {
        serde_json::Value::String(text) => Acr::new(text.as_str()).ok(),
        serde_json::Value::Number(level) => Acr::new(level.to_string()).ok(),
        _ => None,
    }
}

impl_claims_identity_extractor!(PyleIdentity);

/// Builds the token validator from `pyle.auth`. Fetches the JWKS once at
/// boot: a wrong issuer URL stops `pyled` instead of failing every request.
#[producer]
pub async fn create_jwt_validator(
    settings: PyleSettings,
) -> Result<Arc<JwtClaimsValidator>, BootError> {
    let auth = &settings.auth;
    if auth.issuer.is_empty() {
        return Err("pyle.auth.issuer is not set (the Keycloak realm URL)".into());
    }
    if auth.workload.is_some()
        && (auth.jwks_url.is_none()
            || !auth.issuer.starts_with("https://")
            || auth.audience.trim().is_empty()
            || auth.allow_insecure_jwks_url
            || settings.ssh.enabled
            || settings.console.enabled)
    {
        return Err("workload mode requires an HTTPS issuer, explicit JWKS URL, audience, disabled SSH and disabled console".into());
    }
    let mut config = SecurityConfig::new(auth.jwks_url(), &auth.issuer, &auth.audience)
        .with_leeway(auth.leeway_secs);
    if auth.allow_insecure_jwks_url {
        config = config.allow_insecure_jwks_url();
    }
    let jwks = JwksCache::new(config.clone())
        .await
        .map_err(|_| "cannot load the JWKS, check pyle.auth.jwks_url and issuer connectivity")?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::AuthSettings;
    use serde_json::json;

    #[test]
    fn maps_okta_and_entra_id_claims_and_admin_groups() {
        let claims: StandardClaims = serde_json::from_value(json!({
            "sub": "00u12345",
            "email": "alice@corp.example",
            "upn": "alice@corp.example",
            "roles": ["db-readers", "pyle-admins"],
            "iat": 1700000000
        }))
        .unwrap();

        let auth = AuthSettings {
            groups_claim: "roles".into(),
            username_claim: "upn".into(),
            admin_groups: vec!["pyle-admins".into()],
            ..AuthSettings::default()
        };

        let id = PyleIdentity::from_claims_with_settings(claims, &auth).unwrap();
        assert_eq!(id.identity().username.as_str(), "alice@corp.example");
        assert!(id.identity().is_admin);
        assert!(id.roles().contains(&"pyle-admin".to_string()));
        assert_eq!(id.identity().groups.len(), 2);
    }

    #[test]
    fn maps_nested_group_claim_paths() {
        let claims: StandardClaims = serde_json::from_value(json!({
            "sub": "u-nested",
            "preferred_username": "bob",
            "realm_access": { "roles": ["analysts", "oncall"] }
        }))
        .unwrap();

        let auth = AuthSettings {
            groups_claim: "realm_access.roles".into(),
            ..AuthSettings::default()
        };

        let id = PyleIdentity::from_claims_with_settings(claims, &auth).unwrap();
        assert!(!id.identity().is_admin);
        assert_eq!(id.identity().groups.len(), 2);
    }
}
