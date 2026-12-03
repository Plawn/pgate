//! The files of the console, under `/console`.

use r2e::http::header::{self, HeaderValue};
use r2e::http::routing::get;
use r2e::http::{MethodRoutes, Request, Response, Routes};
use r2e::prelude::*;
use r2e::r2e_static::EmbeddedFrontend;

use super::Console;

/// `console/dist` as build.rs found it, or the page that says it is missing.
#[derive(rust_embed::Embed, Clone)]
#[folder = "$OUT_DIR/console"]
struct Assets;

/// To nest under `/console`. An unknown path is the page itself: its router
/// reads the address.
pub fn routes(console: Console) -> Routes {
    EmbeddedFrontend::builder::<Assets>()
        // Only what vite names after its content is kept by a browser.
        .default_cache_control("no-cache")
        .build()
        .into_routes()
        .middleware_fn_with_state(console, guard)
}

/// `/console/`, the address a browser and the identity provider use: nesting
/// under `/console` leaves that one out.
pub fn index(console: Console) -> MethodRoutes {
    get(|_: (), _: Request| async {
        match <Assets as rust_embed::Embed>::get("index.html") {
            Some(page) => (
                [
                    (header::CONTENT_TYPE, "text/html; charset=utf-8"),
                    (header::CACHE_CONTROL, "no-cache"),
                ],
                page.data,
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        }
    })
    .middleware_fn_with_state(console, guard)
}

/// What the page may load and call: itself, and the identity provider for
/// the token. No inline script, no frame around it.
pub(super) fn content_security_policy(issuer: &str) -> Result<HeaderValue, BootError> {
    // scheme://host[:port] of the realm URL.
    let origin = issuer
        .match_indices('/')
        .nth(2)
        .map_or(issuer, |(end, _)| &issuer[..end]);
    let policy = format!(
        "default-src 'self'; connect-src 'self' {origin}; img-src 'self' data:; \
         style-src 'self' 'unsafe-inline'; font-src 'self' data:; object-src 'none'; \
         base-uri 'self'; form-action 'none'; frame-ancestors 'none'"
    );
    HeaderValue::from_str(&policy)
        .map_err(|_| format!("pgate.auth.issuer cannot be named in a header: {issuer:?}").into())
}

/// 404 when the console is off; else the headers of a page that holds an
/// administrator's token.
async fn guard(console: Console, request: Request, next: Next) -> Response {
    let Some(served) = console.served() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        served.content_security_policy.clone(),
    );
    for (name, value) in [
        (header::X_FRAME_OPTIONS, "DENY"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_page_may_call_the_origin_of_the_realm_and_nothing_else() {
        let policy = |issuer| content_security_policy(issuer).unwrap();
        let of_realm = policy("https://sso.example.com/realms/pgate");
        let of_realm = of_realm.to_str().unwrap();
        assert!(of_realm.contains("connect-src 'self' https://sso.example.com;"));
        assert!(of_realm.contains("frame-ancestors 'none'"));
        let with_port = policy("http://localhost:8081/realms/pgate");
        assert!(
            with_port
                .to_str()
                .unwrap()
                .contains("connect-src 'self' http://localhost:8081;")
        );
        assert!(content_security_policy("https://sso.exa\nmple.com/realms/pgate").is_err());
    }
}
