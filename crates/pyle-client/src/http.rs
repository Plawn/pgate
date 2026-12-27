//! Blocking HTTP with errors a user can act on.

use std::time::Duration;

use serde::Serialize;
use ureq::tls::{RootCerts, TlsConfig};

use crate::error::{ErrorKind, Result, fail, fail_as};

pub struct Http {
    agent: ureq::Agent,
}

/// An HTTP answer, whatever its status.
pub struct Reply {
    pub status: u16,
    pub body: String,
}

impl Reply {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn json<T: serde::de::DeserializeOwned>(&self, what: &str) -> Result<T> {
        serde_json::from_str(&self.body).map_err(|e| fail(format!("unexpected {what}: {e}")))
    }

    /// The reason given in an error body: `error_description` / `error` /
    /// `message` of a JSON object, or the raw text.
    pub fn reason(&self) -> String {
        let text = self.body.trim();
        if let Ok(serde_json::Value::Object(fields)) = serde_json::from_str(text) {
            for key in ["error_description", "message", "error"] {
                if let Some(value) = fields.get(key).and_then(|v| v.as_str()) {
                    return value.to_owned();
                }
            }
        }
        if text.is_empty() {
            format!("HTTP {}", self.status)
        } else {
            text.chars().take(300).collect()
        }
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new()
    }
}

impl Http {
    pub fn new() -> Self {
        Self::with_timeout(Duration::from_secs(30))
    }

    pub fn with_timeout(timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            // Statuses are handled by the callers, with the body.
            .http_status_as_error(false)
            // Never follow a redirect with a token or a credential in hand.
            .max_redirects(0)
            .tls_config(
                TlsConfig::builder()
                    .root_certs(RootCerts::PlatformVerifier)
                    // The hybrid key exchange first, as on the tunnel.
                    .unversioned_rustls_crypto_provider(crate::tls::provider())
                    .build(),
            )
            .build();
        Self {
            agent: ureq::Agent::new_with_config(config),
        }
    }

    pub fn get(&self, url: &str) -> Result<Reply> {
        finish(url, self.agent.get(url).call())
    }

    pub fn get_auth(&self, url: &str, bearer: &str) -> Result<Reply> {
        finish(
            url,
            self.agent
                .get(url)
                .header("Authorization", &format!("Bearer {bearer}"))
                .call(),
        )
    }

    pub fn delete_auth(&self, url: &str, bearer: &str) -> Result<Reply> {
        finish(
            url,
            self.agent
                .delete(url)
                .header("Authorization", &format!("Bearer {bearer}"))
                .call(),
        )
    }

    pub fn post_form(&self, url: &str, form: &[(&str, &str)]) -> Result<Reply> {
        finish(url, self.agent.post(url).send_form(form.iter().copied()))
    }

    pub fn post_json(&self, url: &str, bearer: &str, body: &impl Serialize) -> Result<Reply> {
        finish(
            url,
            self.agent
                .post(url)
                .header("Authorization", &format!("Bearer {bearer}"))
                .send_json(body),
        )
    }
}

fn finish(
    url: &str,
    result: std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
) -> Result<Reply> {
    let unreachable = |e: ureq::Error| {
        // Transport errors can contain the complete URI or arbitrary server text.
        let reason = match e {
            ureq::Error::Io(err) => err.kind().to_string(),
            ureq::Error::BadUri(_) => "invalid URI".into(),
            ureq::Error::Timeout(_) => "request timed out".into(),
            ureq::Error::HostNotFound => "host not found".into(),
            ureq::Error::Rustls(_) | ureq::Error::Tls(_) => "TLS connection failed".into(),
            ureq::Error::BodyExceedsLimit(_) => "response too large".into(),
            _ => "HTTP transport error".into(),
        };
        let message = format!("cannot reach {}: {reason}", origin(url));
        fail_as(ErrorKind::Unreachable, message)
    };
    let mut response = result.map_err(unreachable)?;
    let status = response.status().as_u16();
    let body = response.body_mut().read_to_string().map_err(unreachable)?;
    Ok(Reply { status, body })
}

/// `scheme://host[:port]` of a URL, for messages.
fn origin(url: &str) -> String {
    match url::Url::parse(url) {
        Ok(parsed) => parsed.origin().ascii_serialization(),
        Err(_) => "invalid endpoint".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transport_errors_hide_endpoint_secrets_even_for_invalid_uris() {
        for endpoint in [
            "https://alice:sentinel@localhost/path?key=sentinel",
            "invalid-sentinel",
        ] {
            let error = finish(endpoint, Err(ureq::Error::BadUri("sentinel".into())))
                .err()
                .unwrap();
            assert!(!format!("{error} {error:?}").contains("sentinel"));
        }
    }
}
