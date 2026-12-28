//! Default-deny write filter for the console client.

use std::net::SocketAddr;

use crate::controllers::ErrorBody;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use r2e::http::extract::ConnectInfo;
use r2e::http::header::AUTHORIZATION;
use r2e::http::{Method, Request, Response};
use r2e::prelude::*;

use super::{Action, Console};

/// Only configured actions reach the usual JWT-protected controllers.
///
/// The token is read before its signature is checked, and only to refuse: a
/// forged `azp` loses a request that the signature would have lost anyway,
/// and removing a true one breaks the signature.
pub async fn refuse_writes(console: Console, request: Request, next: Next) -> Response {
    let reads = matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    );
    if reads || !request.uri().path().starts_with("/api/") {
        return next.run(request).await;
    }
    let from_console = console.client_id().is_some_and(|client_id| {
        bearer(&request)
            .and_then(authorized_party)
            .is_some_and(|party| party == client_id)
    });
    let candidate = Action::route(request.method(), request.uri().path());
    if !from_console
        || console.configured.get().is_some_and(|c| {
            c.served.is_some() && candidate.is_some_and(|action| c.actions.contains(&action))
        })
    {
        return next.run(request).await;
    }
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|info| info.0.to_string());
    // No user name: nothing in the token is verified yet.
    tracing::warn!(
        target: "pyle::audit",
        event = "console_write_refused",
        method = %request.method(),
        path = request.uri().path(),
        peer,
        "a token of the web console asked for more than a read"
    );
    (
        StatusCode::FORBIDDEN,
        Json(ErrorBody {
            error: "the web console is read-only: use the pyle CLI",
        }),
    )
        .into_response()
}

fn bearer(request: &Request) -> Option<&str> {
    let value = request.headers().get(AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then(|| token.trim())
}

/// The `azp` claim of a JWT: the client the token was issued to.
fn authorized_party(token: &str) -> Option<String> {
    let payload = token.split('.').nth(1)?;
    #[derive(serde::Deserialize)]
    struct Claims {
        azp: String,
    }
    let claims: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
    Some(claims.azp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn token(claims: serde_json::Value) -> String {
        let part = |value: &[u8]| URL_SAFE_NO_PAD.encode(value);
        format!(
            "{}.{}.{}",
            part(br#"{"alg":"RS256"}"#),
            part(claims.to_string().as_bytes()),
            part(b"signature")
        )
    }

    #[test]
    fn the_client_of_a_token_is_its_azp() {
        let of_console = token(json!({ "sub": "s", "azp": "pyle-console" }));
        assert_eq!(
            authorized_party(&of_console).as_deref(),
            Some("pyle-console")
        );
        assert_eq!(authorized_party(&token(json!({ "sub": "s" }))), None);
        assert_eq!(authorized_party(&token(json!({ "azp": 3 }))), None);
        assert_eq!(authorized_party("not a token"), None);
        assert_eq!(authorized_party("a.!!.c"), None);
    }
}
