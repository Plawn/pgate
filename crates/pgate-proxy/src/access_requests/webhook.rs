//! Telling people a request is waiting: one JSON `POST`, `{"text": …}`,
//! which is what a Slack incoming webhook takes.

use std::time::Duration;

use pgate_common::api::AccessRequest;
use r2e::rt;
use serde_json::json;

#[derive(Clone)]
pub struct Webhook {
    http: reqwest::Client,
    url: String,
}

impl Webhook {
    pub fn new(url: String, timeout: Duration) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(timeout)
                .build()
                .unwrap_or_default(),
            url,
        }
    }

    /// Announces `request` without waiting for the answer: the request
    /// exists whether or not anybody could be told.
    pub fn announce(&self, request: &AccessRequest) {
        let (http, url) = (self.http.clone(), self.url.clone());
        let body = json!({ "text": text(request) });
        let id = request.id.clone();
        drop(rt::spawn(async move {
            let sent = http.post(&url).json(&body).send().await;
            match sent.and_then(|answer| answer.error_for_status()) {
                Ok(_) => tracing::debug!(request = %id, "access request announced"),
                // Without the URL: it is the secret of the webhook.
                Err(error) => tracing::warn!(
                    request = %id,
                    error = %error.without_url(),
                    "cannot announce the access request"
                ),
            }
        }));
    }
}

/// What the people who answer read.
pub fn text(request: &AccessRequest) -> String {
    format!(
        "pgate: {} asks for role \"{}\" on database \"{}\" for {}: {}\n\
         Answer with `pgate admin approve {id}` or `pgate admin deny {id}`.",
        request.username,
        request.role,
        request.database,
        lifetime(request.ttl_secs.get()),
        request.reason,
        id = request.id,
    )
}

/// `5400` → `1h30m`.
pub fn lifetime(secs: u64) -> String {
    let (hours, minutes, seconds) = (secs / 3600, secs % 3600 / 60, secs % 60);
    let mut text = String::new();
    for (value, unit) in [(hours, 'h'), (minutes, 'm'), (seconds, 's')] {
        if value > 0 {
            text.push_str(&format!("{value}{unit}"));
        }
    }
    text
}

#[cfg(test)]
mod tests {
    use super::lifetime;

    #[test]
    fn a_lifetime_reads_in_hours_minutes_and_seconds() {
        assert_eq!(lifetime(5400), "1h30m");
        assert_eq!(lifetime(3600), "1h");
        assert_eq!(lifetime(61), "1m1s");
    }
}
