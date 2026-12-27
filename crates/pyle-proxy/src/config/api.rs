//! `pyle.auth` and `pyle.api`: the HTTP port.

use serde::Deserialize;

use super::unset;

/// Validation of the OIDC access tokens presented to the control API
/// (Keycloak, Okta, Microsoft Entra ID, Google Workspace, or any standard OIDC IdP).
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct AuthSettings {
    /// Dedicated machine-only OIDC deployment. No human fallback.
    pub workload: Option<crate::security::Workload>,
    /// Expected `iss`: the OIDC issuer URL, exactly as the IdP advertises it.
    pub issuer: String,
    /// JWKS endpoint; defaults to `<issuer>/protocol/openid-connect/certs` (Keycloak).
    /// Set explicitly for Okta (`<issuer>/v1/keys`), Entra ID, or Google Workspace.
    #[serde(deserialize_with = "unset::secret")]
    pub jwks_url: Option<secrecy::SecretString>,
    /// Expected `aud`. Also the Keycloak client whose roles carry [`Self::admin_role`].
    pub audience: String,
    /// Client role (on the `audience` client) that makes a user a pyle admin.
    pub admin_role: String,
    /// Optional IdP group names that also grant pyle admin privileges (for IdPs
    /// without Keycloak client roles, such as Okta, Entra ID, or Google Workspace).
    pub admin_groups: Vec<String>,
    /// Dotted claim path carrying the user's group list (default: `"groups"`).
    /// Examples: `"groups"`, `"roles"`, `"realm_access.roles"`.
    pub groups_claim: String,
    /// Claim carrying the human-readable username (default: `"preferred_username"`).
    /// Examples: `"preferred_username"`, `"email"`, `"upn"`.
    pub username_claim: String,
    /// Public OIDC client the CLI logs in with; advertised by `GET /api/v1/auth`.
    pub cli_client_id: String,
    /// Clock skew tolerated on `exp` / `nbf`.
    pub leeway_secs: u64,
    /// Accept an `http://` JWKS URL. Local development only: on plain HTTP a
    /// network attacker can substitute the signing keys.
    pub allow_insecure_jwks_url: bool,
}

impl Default for AuthSettings {
    fn default() -> Self {
        Self {
            workload: None,
            issuer: String::new(),
            jwks_url: None,
            audience: "pyle-api".into(),
            admin_role: "pyle-admin".into(),
            admin_groups: Vec::new(),
            groups_claim: "groups".into(),
            username_claim: "preferred_username".into(),
            cli_client_id: "pyle-cli".into(),
            leeway_secs: 30,
            allow_insecure_jwks_url: false,
        }
    }
}

impl AuthSettings {
    pub fn jwks_url(&self) -> String {
        match &self.jwks_url {
            Some(url) => secrecy::ExposeSecret::expose_secret(url).to_owned(),
            None => format!(
                "{}/protocol/openid-connect/certs",
                self.issuer.trim_end_matches('/')
            ),
        }
    }
}

/// The HTTP control API.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct ApiSettings {
    /// Require TPM creation attestations signed by a pre-enrolled AK for this subject.
    pub tpm_enrollment: Option<String>,
    /// Log the leftmost `X-Forwarded-For` address as the client address.
    /// Enable only behind a reverse proxy that overwrites the header.
    pub trust_forwarded_for: bool,
    /// Certificates one identity may request.
    pub cert_rate_limit: RateLimitSettings,
    /// Requests one identity may send to the admin routes and to the list of
    /// databases.
    pub rate_limit: RateLimitSettings,
    /// Refused tokens one client address may present.
    pub auth_failure_rate_limit: RateLimitSettings,
}

impl Default for ApiSettings {
    fn default() -> Self {
        Self {
            tpm_enrollment: None,
            trust_forwarded_for: false,
            cert_rate_limit: RateLimitSettings::default(),
            rate_limit: RateLimitSettings {
                max: 300,
                window_secs: 60,
            },
            auth_failure_rate_limit: RateLimitSettings {
                max: 30,
                window_secs: 60,
            },
        }
    }
}

/// A budget: `max` per `window_secs`. The default is the one of certificates.
#[derive(Deserialize, Clone, Debug)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitSettings {
    /// 0 disables the limit.
    pub max: u64,
    pub window_secs: u64,
}

impl Default for RateLimitSettings {
    fn default() -> Self {
        Self {
            max: 10,
            window_secs: 60,
        }
    }
}
