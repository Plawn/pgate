//! The OAuth 2.0 / OpenID Connect calls of a public native client:
//! Authorization Code + PKCE, device flow, refresh and revocation.

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Result, fail};
use crate::http::{Http, Reply};

const SCOPE: &str = "openid";

/// The endpoints of the realm, from its discovery document.
#[derive(Deserialize, Debug, Clone)]
pub struct Provider {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub device_authorization_endpoint: Option<String>,
    pub revocation_endpoint: Option<String>,
}

pub fn discover(http: &Http, issuer: &str) -> Result<Provider> {
    let url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let reply = http.get(&url)?;
    if !reply.is_success() {
        return Err(fail(format!(
            "the identity provider at {issuer} did not describe itself: {}",
            reply.reason()
        )));
    }
    let provider: Provider = reply.json("OpenID configuration")?;
    // The document must be about the issuer pgated named (OIDC Discovery 4.3).
    if provider.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
        return Err(fail(format!(
            "the identity provider at {issuer} says it is {}",
            provider.issuer
        )));
    }
    Ok(provider)
}

/// `bytes` random bytes, base64url encoded.
pub fn random_token(bytes: usize) -> Result<String> {
    let mut buffer = vec![0u8; bytes];
    getrandom::fill(&mut buffer).map_err(|e| fail(format!("no random source: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

/// A PKCE verifier and its S256 challenge (RFC 7636).
pub struct Pkce {
    pub verifier: String,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Result<Self> {
        let verifier = random_token(48)?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Ok(Self {
            verifier,
            challenge,
        })
    }
}

/// What a successful token request yields. Nothing here is ever written to
/// disk except the refresh token, by the store.
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: Option<String>,
}

#[derive(Deserialize, Default)]
struct OAuthError {
    #[serde(default)]
    error: String,
    #[serde(default)]
    error_description: Option<String>,
}

impl OAuthError {
    fn of(reply: &Reply) -> Self {
        serde_json::from_str(&reply.body).unwrap_or_default()
    }

    fn describe(&self, reply: &Reply) -> String {
        match (&self.error_description, self.error.is_empty()) {
            (Some(description), false) => format!("{} ({description})", self.error),
            (None, false) => self.error.clone(),
            _ => reply.reason(),
        }
    }
}

fn tokens(reply: &Reply) -> Result<Tokens> {
    let response: TokenResponse = reply.json("token response")?;
    Ok(Tokens {
        access_token: response.access_token,
        refresh_token: response.refresh_token,
    })
}

/// The URL the browser must open.
pub fn authorize_url(
    provider: &Provider,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    pkce: &Pkce,
) -> Result<String> {
    let url = url::Url::parse_with_params(
        &provider.authorization_endpoint,
        [
            ("client_id", client_id),
            ("response_type", "code"),
            ("scope", SCOPE),
            ("redirect_uri", redirect_uri),
            ("state", state),
            ("code_challenge", &pkce.challenge),
            ("code_challenge_method", "S256"),
        ],
    )
    .map_err(|e| fail(format!("invalid authorization endpoint: {e}")))?;
    Ok(url.into())
}

pub fn exchange_code(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    code: &str,
    redirect_uri: &str,
    pkce: &Pkce,
) -> Result<Tokens> {
    let reply = http.post_form(
        &provider.token_endpoint,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client_id),
            ("code", code),
            ("redirect_uri", redirect_uri),
            ("code_verifier", &pkce.verifier),
        ],
    )?;
    if !reply.is_success() {
        return Err(fail(format!(
            "login failed: the identity provider refused the authorization code: {}",
            OAuthError::of(&reply).describe(&reply)
        )));
    }
    tokens(&reply)
}

pub enum RefreshError {
    /// The refresh token is expired, revoked, or its session is gone.
    SessionEnded,
    Other(crate::error::CliError),
}

pub fn refresh(
    http: &Http,
    token_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> std::result::Result<Tokens, RefreshError> {
    let reply = http
        .post_form(
            token_endpoint,
            &[
                ("grant_type", "refresh_token"),
                ("client_id", client_id),
                ("refresh_token", refresh_token),
            ],
        )
        .map_err(RefreshError::Other)?;
    if reply.is_success() {
        return tokens(&reply).map_err(RefreshError::Other);
    }
    let error = OAuthError::of(&reply);
    if error.error == "invalid_grant" {
        return Err(RefreshError::SessionEnded);
    }
    Err(RefreshError::Other(fail(format!(
        "could not refresh the session: {}",
        error.describe(&reply)
    ))))
}

/// What the user must do to approve a device login.
#[derive(Deserialize, Debug)]
pub struct DevicePrompt {
    device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: Option<String>,
    expires_in: u64,
    interval: Option<u64>,
}

/// Device Authorization Grant (RFC 8628): `show` tells the user where to go,
/// then the token endpoint is polled until they approve, refuse, or time out.
pub fn device_login(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    show: impl FnOnce(&DevicePrompt),
) -> Result<Tokens> {
    let endpoint = provider.device_authorization_endpoint.as_deref().ok_or_else(|| {
        fail("the identity provider does not offer device login; use `pgate login` with a browser")
    })?;
    // Keycloak applies the client's PKCE policy to the device flow as well.
    let pkce = Pkce::generate()?;
    let reply = http.post_form(
        endpoint,
        &[
            ("client_id", client_id),
            ("scope", SCOPE),
            ("code_challenge", &pkce.challenge),
            ("code_challenge_method", "S256"),
        ],
    )?;
    if !reply.is_success() {
        return Err(fail(format!(
            "device login could not start: {}",
            OAuthError::of(&reply).describe(&reply)
        )));
    }
    let prompt: DevicePrompt = reply.json("device authorization response")?;
    show(&prompt);

    let deadline = Instant::now() + Duration::from_secs(prompt.expires_in);
    let mut interval = Duration::from_secs(prompt.interval.unwrap_or(5));
    loop {
        std::thread::sleep(interval.max(Duration::from_millis(200)));
        if Instant::now() >= deadline {
            return Err(fail("login timed out: the code was not approved in time"));
        }
        let reply = http.post_form(
            &provider.token_endpoint,
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("client_id", client_id),
                ("device_code", &prompt.device_code),
                ("code_verifier", &pkce.verifier),
            ],
        )?;
        if reply.is_success() {
            return tokens(&reply);
        }
        let error = OAuthError::of(&reply);
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += Duration::from_secs(5),
            "access_denied" => return Err(fail("login cancelled: the request was denied")),
            "expired_token" => {
                return Err(fail("login timed out: the code was not approved in time"));
            }
            _ => {
                return Err(fail(format!(
                    "device login failed: {}",
                    error.describe(&reply)
                )));
            }
        }
    }
}

/// Token revocation (RFC 7009): ends the session behind the refresh token.
pub fn revoke(
    http: &Http,
    revocation_endpoint: &str,
    client_id: &str,
    refresh_token: &str,
) -> Result<()> {
    let reply = http.post_form(
        revocation_endpoint,
        &[
            ("client_id", client_id),
            ("token", refresh_token),
            ("token_type_hint", "refresh_token"),
        ],
    )?;
    if reply.is_success() {
        Ok(())
    } else {
        Err(fail(format!(
            "the identity provider did not revoke the session: {}",
            OAuthError::of(&reply).describe(&reply)
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pkce_challenge_is_the_s256_of_the_verifier() {
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");

        let pkce = Pkce::generate().unwrap();
        assert!((43..=128).contains(&pkce.verifier.len()));
        assert_eq!(
            pkce.challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.as_bytes()))
        );
        assert_ne!(pkce.verifier, Pkce::generate().unwrap().verifier);
    }
}
