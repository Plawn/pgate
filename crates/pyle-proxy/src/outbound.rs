//! HTTP clients for integrations carrying credentials or sensitive payloads.

use std::time::Duration;

/// A redirect must never forward an integration's request to a different endpoint.
pub(crate) fn client(timeout: Duration) -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
}
