//! The OAuth 2.0 / OpenID Connect calls of a public native client:
//! Authorization Code + PKCE, device flow, refresh and revocation.

mod demand;
mod device;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::error::{Result, fail};
use crate::http::{Http, Reply};

pub use self::demand::Demand;
pub use self::device::{DevicePrompt, device_login};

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
            OAuthError::of(reply).describe()
        )));
    }
    let provider: Provider = reply.json("OpenID configuration")?;
    // The document must be about the issuer pyled named (OIDC Discovery 4.3).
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
    let mut buffer = zeroize::Zeroizing::new(vec![0u8; bytes]);
    getrandom::fill(&mut buffer).map_err(|e| fail(format!("no random source: {e}")))?;
    Ok(URL_SAFE_NO_PAD.encode(&*buffer))
}

/// An OIDC credential. Expose plaintext only at an HTTP or storage boundary.
#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub struct Token(secrecy::SecretString);

impl Token {
    pub fn expose(&self) -> &str {
        use secrecy::ExposeSecret;
        self.0.expose_secret()
    }
}

impl From<String> for Token {
    fn from(value: String) -> Self {
        Self(value.into())
    }
}

/// A PKCE verifier and its S256 challenge (RFC 7636).
pub struct Pkce {
    pub verifier: Token,
    pub challenge: String,
}

impl Pkce {
    pub fn generate() -> Result<Self> {
        let verifier = random_token(48)?;
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        Ok(Self {
            verifier: verifier.into(),
            challenge,
        })
    }
}

/// What a successful token request yields. Nothing here is ever written to
/// disk except the refresh token, by the store.
#[derive(Debug, Deserialize)]
pub struct Tokens {
    pub access_token: Token,
    pub refresh_token: Option<Token>,
}

// A provider can echo credentials in any field, including error_description.
// Only known protocol codes may leave the authentication boundary.
pub(crate) fn public_error(code: &str) -> Option<&str> {
    match code {
        "invalid_request"
        | "invalid_client"
        | "invalid_grant"
        | "invalid_scope"
        | "unauthorized_client"
        | "unsupported_grant_type"
        | "unsupported_response_type"
        | "access_denied"
        | "server_error"
        | "temporarily_unavailable"
        | "authorization_pending"
        | "slow_down"
        | "expired_token"
        | "interaction_required"
        | "login_required"
        | "consent_required" => Some(code),
        _ => None,
    }
}

struct OAuthError {
    error: String,
    status: u16,
}

impl OAuthError {
    fn of(reply: Reply) -> Self {
        #[derive(Deserialize)]
        struct Code<'a> {
            error: &'a str,
        }
        let body = zeroize::Zeroizing::new(reply.body);
        let error = serde_json::from_str::<Code<'_>>(&body)
            .ok()
            .and_then(|code| public_error(code.error))
            .unwrap_or_default()
            .to_owned();
        Self {
            error,
            status: reply.status,
        }
    }

    fn describe(&self) -> String {
        if self.error.is_empty() {
            format!("HTTP {}", self.status)
        } else {
            self.error.clone()
        }
    }
}

fn tokens(reply: Reply) -> Result<Tokens> {
    let body = zeroize::Zeroizing::new(reply.body);
    serde_json::from_str(&body).map_err(|error| {
        fail(format!(
            "unexpected token response at line {}, column {}",
            error.line(),
            error.column()
        ))
    })
}

/// The URL the browser must open.
pub fn authorize_url(
    provider: &Provider,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    pkce: &Pkce,
    demand: &Demand,
) -> Result<String> {
    let mut url = url::Url::parse_with_params(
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
    let is_loopback = url
        .host_str()
        .is_some_and(|h| matches!(h, "localhost" | "127.0.0.1" | "::1" | "[::1]"));
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        return Err(fail(format!(
            "refusing non-HTTPS authorization endpoint `{}`",
            provider.authorization_endpoint
        )));
    }
    for (name, value) in demand.params() {
        url.query_pairs_mut().append_pair(name, &value);
    }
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
            ("code_verifier", pkce.verifier.expose()),
        ],
    )?;
    if !reply.is_success() {
        return Err(fail(format!(
            "login failed: the identity provider refused the authorization code: {}",
            OAuthError::of(reply).describe()
        )));
    }
    tokens(reply)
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
        return tokens(reply).map_err(RefreshError::Other);
    }
    let error = OAuthError::of(reply);
    if error.error == "invalid_grant" {
        return Err(RefreshError::SessionEnded);
    }
    Err(RefreshError::Other(fail(format!(
        "could not refresh the session: {}",
        error.describe()
    ))))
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
            OAuthError::of(reply).describe()
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oidc_secrets_stay_out_of_nested_debug_and_errors() {
        let reply = |body: &str| Reply {
            status: 200,
            body: body.into(),
        };
        let pair = tokens(reply(
            r#"{"access_token":"synthetic-access","refresh_token":"synthetic-refresh"}"#,
        ))
        .unwrap();
        assert_eq!(pair.access_token.expose(), "synthetic-access");
        assert!(!format!("{:?}", Some(vec![pair])).contains("synthetic"));
        let error = tokens(reply(r#"{"access_token": ["synthetic"]}"#)).unwrap_err();
        assert!(!error.to_string().contains("synthetic"));
    }

    #[test]
    fn provider_errors_never_repeat_arbitrary_fields() {
        for (body, expected) in [
            (
                r#"{"error":"invalid_client","error_description":"sentinel-secret"}"#,
                "invalid_client",
            ),
            (r#"{"error":"sentinel-secret"}"#, "HTTP 400"),
            ("sentinel-secret", "HTTP 400"),
        ] {
            let error = OAuthError::of(Reply {
                status: 400,
                body: body.into(),
            });
            assert_eq!(error.describe(), expected);
        }
    }

    #[test]
    fn pkce_challenge_is_the_s256_of_the_verifier() {
        // RFC 7636, appendix B.
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert_eq!(challenge, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");

        let pkce = Pkce::generate().unwrap();
        assert!((43..=128).contains(&pkce.verifier.expose().len()));
        assert_eq!(
            pkce.challenge,
            URL_SAFE_NO_PAD.encode(Sha256::digest(pkce.verifier.expose().as_bytes()))
        );
        assert_ne!(
            pkce.verifier.expose(),
            Pkce::generate().unwrap().verifier.expose()
        );
    }

    #[test]
    fn the_authorization_url_carries_what_the_login_asks() {
        let provider: Provider = serde_json::from_value(serde_json::json!({
            "issuer": "https://sso.example.com",
            "authorization_endpoint": "https://sso.example.com/auth",
            "token_endpoint": "https://sso.example.com/token",
        }))
        .unwrap();
        let pkce = Pkce::generate().unwrap();
        let url = |demand: &Demand| {
            authorize_url(
                &provider,
                "pyle-cli",
                "http://127.0.0.1:1/cb",
                "st",
                &pkce,
                demand,
            )
            .unwrap()
        };
        let plain = url(&Demand::default());
        assert!(!plain.contains("acr_values") && !plain.contains("max_age"));
        let demand = Demand {
            acr_values: Some("2 gold".into()),
            max_age: Some(0),
        };
        assert!(url(&demand).ends_with("&acr_values=2+gold&max_age=0"));
    }
}
