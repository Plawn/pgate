//! Telling people a request is waiting: one JSON `POST`, `{"text": …}`,
//! which is what a Slack incoming webhook takes.

use std::time::Duration;

use pyle_common::api::AccessRequest;
use r2e::rt;
use serde_json::{Value, json};

use crate::config::WebhookFormat;

#[derive(Clone)]
pub struct Webhook {
    http: reqwest::Client,
    url: secrecy::SecretString,
    format: WebhookFormat,
}

impl Webhook {
    pub fn new(url: String, timeout: Duration) -> Self {
        Self::with_format(url, timeout, WebhookFormat::Generic)
    }

    pub fn with_format(url: String, timeout: Duration, format: WebhookFormat) -> Self {
        Self {
            http: reqwest::Client::builder()
                .timeout(timeout)
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap_or_default(),
            url: url.into(),
            format,
        }
    }

    /// Announces `request` without waiting for the answer: the request
    /// exists whether or not anybody could be told.
    pub fn announce(&self, request: &AccessRequest) {
        let (http, url) = (self.http.clone(), self.url.clone());
        let body = payload(request, self.format);
        let id = request.id.clone();
        drop(rt::spawn(async move {
            let sent = http
                .post(secrecy::ExposeSecret::expose_secret(&url))
                .json(&body)
                .send()
                .await;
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

/// Escapes Slack mrkdwn special characters so user-controlled fields cannot
/// inject mentions (`<!channel>`) or disguised links (`<https://...|text>`).
fn escape_slack(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// What the people who answer read.
pub fn text(request: &AccessRequest) -> String {
    format!(
        "pyle: {} asks for role \"{}\" on database \"{}\" for {}: {}\n\
         Answer with `pyle admin approve {id}` or `pyle admin deny {id}`.",
        escape_slack(&request.username),
        escape_slack(&request.role),
        escape_slack(&request.database),
        lifetime(request.ttl_secs.get()),
        escape_slack(&request.reason),
        id = request.id,
    )
}

/// Formats the webhook body according to [`WebhookFormat`].
pub fn payload(request: &AccessRequest, format: WebhookFormat) -> Value {
    let summary = text(request);
    match format {
        WebhookFormat::Generic => json!({ "text": summary }),
        WebhookFormat::SlackBlocks => json!({
            "text": summary,
            "blocks": [
                {
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": summary }
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "text": { "type": "plain_text", "text": "Approve" },
                            "style": "primary",
                            "action_id": "pyle_approve",
                            "value": request.id.as_str(),
                        },
                        {
                            "type": "button",
                            "text": { "type": "plain_text", "text": "Deny" },
                            "style": "danger",
                            "action_id": "pyle_deny",
                            "value": request.id.as_str(),
                        }
                    ]
                }
            ]
        }),
        WebhookFormat::TeamsAdaptiveCard => json!({
            "type": "message",
            "attachments": [{
                "contentType": "application/vnd.microsoft.card.adaptive",
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "body": [
                        { "type": "TextBlock", "text": "pyle Access Request", "weight": "Bolder", "size": "Medium" },
                        { "type": "TextBlock", "text": summary, "wrap": true }
                    ],
                    "actions": [
                        { "type": "Action.Submit", "title": "Approve", "data": { "action": "approve", "request_id": request.id.as_str() } },
                        { "type": "Action.Submit", "title": "Deny", "data": { "action": "deny", "request_id": request.id.as_str() } }
                    ]
                }
            }]
        }),
    }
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
