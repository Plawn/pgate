//! Device Authorization Grant (RFC 8628): a login approved from another
//! device.

use std::time::{Duration, Instant};

use serde::Deserialize;

use super::{Demand, OAuthError, Pkce, Provider, SCOPE, Token, Tokens, tokens};
use crate::error::{Result, fail};
use crate::http::Http;

/// What the user must do to approve a device login.
#[derive(Deserialize, Debug)]
pub struct DevicePrompt {
    device_code: Token,
    pub user_code: Token,
    pub verification_uri: Token,
    pub verification_uri_complete: Option<Token>,
    expires_in: u64,
    interval: Option<u64>,
}

/// Device Authorization Grant (RFC 8628): `show` tells the user where to go,
/// then the token endpoint is polled until they approve, refuse, or time out.
pub fn device_login(
    http: &Http,
    provider: &Provider,
    client_id: &str,
    demand: &Demand,
    show: impl FnOnce(&DevicePrompt),
) -> Result<Tokens> {
    let endpoint = provider.device_authorization_endpoint.as_deref().ok_or_else(|| {
        fail("the identity provider does not offer device login; use `pyle login` with a browser")
    })?;
    // Keycloak applies the client's PKCE policy to the device flow as well.
    let pkce = Pkce::generate()?;
    let asked = demand.params();
    let mut form = vec![
        ("client_id", client_id),
        ("scope", SCOPE),
        ("code_challenge", pkce.challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    form.extend(asked.iter().map(|(name, value)| (*name, value.as_str())));
    let reply = http.post_form(endpoint, &form)?;
    if !reply.is_success() {
        return Err(fail(format!(
            "device login could not start: {}",
            OAuthError::of(reply).describe()
        )));
    }
    let prompt: DevicePrompt = serde_json::from_str(&zeroize::Zeroizing::new(reply.body))
        .map_err(|_| fail("unexpected device authorization response"))?;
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
                ("device_code", prompt.device_code.expose()),
                ("code_verifier", pkce.verifier.expose()),
            ],
        )?;
        if reply.is_success() {
            return tokens(reply);
        }
        let error = OAuthError::of(reply);
        match error.error.as_str() {
            "authorization_pending" => {}
            "slow_down" => interval += Duration::from_secs(5),
            "access_denied" => return Err(fail("login cancelled: the request was denied")),
            "expired_token" => {
                return Err(fail("login timed out: the code was not approved in time"));
            }
            _ => {
                return Err(fail(format!("device login failed: {}", error.describe())));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn debug_omits_device_code_and_user_links() {
        let prompt: DevicePrompt = serde_json::from_str(
            r#"{
            "device_code":"sentinel-private","user_code":"sentinel-public",
            "verification_uri":"https://localhost/sentinel-login",
            "verification_uri_complete":"https://localhost/?user_code=sentinel-public",
            "expires_in":60
        }"#,
        )
        .unwrap();
        assert_eq!(prompt.user_code.expose(), "sentinel-public");
        assert!(!format!("{prompt:?} {prompt:#?}").contains("sentinel"));
    }
}
