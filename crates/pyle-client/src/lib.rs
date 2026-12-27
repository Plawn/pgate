//! Standalone pyle SDK for the CLI and desktop hosts.
//! Use PyleClient for interactive authentication and profile refresh, then
//! Session for discovery, temporary access and mTLS connection setup.
pub mod callback;
pub mod devices;
pub mod enterprise;
pub mod error;
pub mod http;
mod keyring;
pub mod mdm;
pub mod oidc;
pub mod session;
pub mod ssh;
pub mod store;
pub mod tls;
pub mod tunnel;

pub use error::{CliError as Error, ErrorKind, Result};
pub use pyle_common as common;
fn unix_secs(t: std::time::SystemTime) -> u64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Constant-time comparison without leaking byte length.
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use sha2::{Digest, Sha256};
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for (x, y) in da.iter().zip(db.iter()) {
        diff |= std::hint::black_box(*x ^ *y);
    }
    std::hint::black_box(diff) == 0
}

mod agent;
pub mod broker;
mod client;
use crate::{
    error::fail,
    http::Http,
    session::Credentials,
    store::{Profile, ProfileDir, TokenStorePreference},
};
pub use client::{DirectConnection, Login, Logout, PyleClient, Session, logout_profile};
pub fn normalize_server(server: &str) -> Result<(url::Url, String)> {
    let url =
        url::Url::parse(server).map_err(|e| fail(format!("invalid server URL `{server}`: {e}")))?;
    let Some(host) = url.host_str() else {
        return Err(fail(format!(
            "invalid server URL `{server}`: expected https://host[:port]"
        )));
    };
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    if url.scheme() != "https" && !(url.scheme() == "http" && is_loopback) {
        return Err(fail(format!(
            "invalid server URL `{server}`: expected https://host[:port] (http:// is only allowed on loopback)"
        )));
    }
    if url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(fail(format!(
            "invalid server URL `{server}`: no credentials, query or fragment"
        )));
    }
    let base = url.as_str().trim_end_matches('/').to_owned();
    Ok((url, base))
}

pub fn store_login(
    http: &Http,
    dir: &ProfileDir,
    profile: &mut Profile,
    previous: Option<&Profile>,
    credentials: &Credentials,
    refresh_token: Option<&str>,
    token_preference: TokenStorePreference,
) -> Result<()> {
    if credentials.requires_refresh() && refresh_token.is_none() {
        return Err(fail("protected profiles require a refresh token"));
    }
    let certificate = &credentials.certificate;
    profile.identity = certificate.identity.clone();
    profile.serial = certificate.serial.clone();
    profile.not_after = unix_secs(certificate.not_after);

    // Best effort: a server that cannot say where its PostgreSQL port is must
    // not cost the user the login they just went through. Keep the previous
    // server CA when renewing if `/api/v1/proxy` could not be reached.
    let server_ca = match session::discover(http, &profile.server) {
        Ok(answer) => {
            profile.endpoints = answer.endpoints;
            profile.pg = session::resolve(&profile.server, answer.host, answer.port).ok();
            answer.ca
        }
        Err(_) => previous
            .filter(|prev| prev.server == profile.server)
            .and_then(|prev| dir.server_ca_path(prev))
            .and_then(|path| std::fs::read_to_string(path).ok()),
    };

    profile.key_store = credentials.key.store;
    let pem = credentials.key.file_pem();
    dir.commit_generation(
        profile,
        previous,
        crate::store::NewGeneration {
            key_pem: pem.as_deref().unwrap_or_default(),
            cert_pem: &credentials.cert_pem,
            ca_pem: &credentials.ca_pem,
            server_ca_pem: server_ca.as_deref(),
            refresh_token,
            token_preference,
        },
    )?;
    agent::remember(dir, profile, credentials);
    Ok(())
}
