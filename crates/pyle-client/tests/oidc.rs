//! Use the same loopback issuer as the CLI, without a profile or OS keyring.
use pyle_client::{
    http::Http,
    oidc::{self, Demand, Pkce, RefreshError},
};
use pyle_testkit::oidc::Stub;

#[test]
fn login_rotation_and_revocation_are_bound_to_the_issuer() {
    let stub = Stub::start();
    let http = Http::new();
    let provider = oidc::discover(&http, &format!("{}/realms/pyle", stub.url())).unwrap();
    let pkce = Pkce::generate().unwrap();
    let redirect = "http://127.0.0.1:8000/callback";
    let client = "pyle-cli";
    let url = oidc::authorize_url(
        &provider,
        client,
        redirect,
        "synthetic-state-1",
        &pkce,
        &Demand::default(),
    )
    .unwrap();
    let callback = url::Url::parse(&stub.approve(&url)).unwrap();
    let code = callback.query_pairs().find(|(k, _)| k == "code").unwrap().1;
    let tokens = oidc::exchange_code(&http, &provider, client, &code, redirect, &pkce).unwrap();
    let original = tokens.refresh_token.unwrap();
    let refresh = |t: &str| oidc::refresh(&http, &provider.token_endpoint, client, t);
    let Ok(next) = refresh(original.expose()) else {
        panic!("first refresh refused")
    };
    assert!(matches!(
        refresh(original.expose()),
        Err(RefreshError::SessionEnded)
    ));
    let rotated = next.refresh_token.unwrap();
    oidc::revoke(
        &http,
        provider.revocation_endpoint.as_deref().unwrap(),
        client,
        rotated.expose(),
    )
    .unwrap();
    assert!(matches!(
        refresh(rotated.expose()),
        Err(RefreshError::SessionEnded)
    ));
    assert!(stub.state().refresh_tokens.is_empty());
}
