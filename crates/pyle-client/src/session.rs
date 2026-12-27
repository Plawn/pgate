//! Talking to pyled as the logged-in user: a fresh access token from the
//! stored refresh token, and the certificate exchange.

use std::time::SystemTime;

use pyle_ca::{TrustStore, VerifiedCertificate};
use pyle_common::api::{
    AuthConfigResponse, CertRequest, CertResponse, DatabaseAccess, DatabasesResponse, ProxyResponse,
};

use crate::error::{ErrorKind, Result, fail, fail_as, refused};
use crate::http::Http;
use crate::oidc::{self, RefreshError};
use crate::store::{PgEndpoint, Profile, ProfileDir, TokenStorePreference};

pub const LOGIN_AGAIN: &str = "your session has expired or was revoked: run `pyle login`";

/// An access token for the control API, obtained with the profile's refresh
/// token. It lives in memory only. Keycloak rotates refresh tokens: the new
/// one replaces the old one in the store.
pub fn access_token(http: &Http, dir: &ProfileDir, profile: &mut Profile) -> Result<oidc::Token> {
    let _guard = dir.lock()?;
    let latest = dir
        .load()?
        .ok_or_else(|| fail_as(ErrorKind::NotLoggedIn, LOGIN_AGAIN))?;
    if latest.server != profile.server || latest.identity.sub != profile.identity.sub {
        return Err(fail_as(ErrorKind::NotLoggedIn, LOGIN_AGAIN));
    }
    *profile = latest;
    refresh_locked(http, dir, profile)
}
pub fn refresh_locked(http: &Http, dir: &ProfileDir, profile: &mut Profile) -> Result<oidc::Token> {
    profile.check_storage()?;
    if profile.token_store == crate::store::TokenStore::File
        && TokenStorePreference::from_env()? != TokenStorePreference::File
    {
        return Err(fail_as(
            ErrorKind::NotLoggedIn,
            "file token disabled. Run pyle login to use the system keyring",
        ));
    }
    let refresh_token = dir
        .load_refresh_token(profile)
        .ok_or_else(|| fail_as(ErrorKind::NotLoggedIn, LOGIN_AGAIN))?;
    let tokens = oidc::refresh(
        http,
        &profile.token_endpoint,
        &profile.client_id,
        refresh_token.expose(),
    )
    .map_err(|e| match e {
        RefreshError::SessionEnded => fail_as(ErrorKind::NotLoggedIn, LOGIN_AGAIN),
        RefreshError::Other(e) => e,
    })?;
    if let Some(rotated) = tokens
        .refresh_token
        .filter(|new| new.expose() != refresh_token.expose())
    {
        let preference = match profile.token_store {
            crate::store::TokenStore::Keyring => TokenStorePreference::Keyring,
            crate::store::TokenStore::File => TokenStorePreference::File,
        };
        dir.save_refresh_token(profile, rotated.expose(), preference)?;
    }
    Ok(tokens.access_token)
}

/// `GET /api/v1/auth`: which identity provider and client to log in with.
pub fn auth_config(http: &Http, server: &str) -> Result<AuthConfigResponse> {
    let reply = http.get(&format!("{server}/api/v1/auth"))?;
    if !reply.is_success() {
        return Err(fail(format!(
            "{server} does not look like a pyle server (HTTP {} on /api/v1/auth)",
            reply.status
        )));
    }
    reply.json("answer from pyled")
}

/// `GET /api/v1/proxy`: where the PostgreSQL port of `server` is, and the CA
pub fn discover(http: &Http, server: &str) -> Result<ProxyResponse> {
    let reply = http.get(&format!("{server}/api/v1/proxy"))?;
    if !reply.is_success() {
        return Err(fail(format!(
            "{server} did not say where its PostgreSQL port is (HTTP {} on /api/v1/proxy)",
            reply.status
        )));
    }
    let answer: ProxyResponse = reply.json("answer from pyled")?;
    Ok(answer)
}
pub fn pg_endpoint(http: &Http, server: &str) -> Result<(PgEndpoint, Option<String>)> {
    let answer = discover(http, server)?;
    Ok((resolve(server, answer.host, answer.port)?, answer.ca))
}
pub fn resolve(server: &str, host: Option<String>, port: u16) -> Result<PgEndpoint> {
    if port == 0 {
        return Err(fail("protocol is unavailable"));
    }
    let host = match host.filter(|host| !host.is_empty()) {
        Some(host) => host,
        // Same machine as the API. An IPv6 literal comes in brackets.
        None => url::Url::parse(server)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .map(|host| host.trim_matches(['[', ']']).to_owned())
            .ok_or_else(|| fail(format!("no host in server URL {server}")))?,
    };
    let endpoint = PgEndpoint { host, port };
    Ok(endpoint)
}

/// Asks the server where its PostgreSQL port is and records the answer in
/// the profile and its directory.
pub fn refresh_pg_endpoint(http: &Http, dir: &ProfileDir, profile: &mut Profile) -> Result<()> {
    let (endpoint, ca) = pg_endpoint(http, &profile.server)?;
    dir.save_server_ca(profile, ca.as_deref())?;
    profile.pg = Some(endpoint);
    dir.save(profile)
}

/// A freshly issued certificate with its private key.
pub struct Credentials {
    pub(crate) key: crate::agent::Key,
    pub(crate) tls: std::sync::Arc<rustls::sign::CertifiedKey>,
    pub cert_pem: String,
    pub ca_pem: String,
    pub certificate: VerifiedCertificate,
}

impl Credentials {
    pub fn requires_refresh(&self) -> bool {
        self.key.store != crate::store::KeyStore::File
    }
}

/// `GET /api/v1/databases`: what the identity of `access_token` may use.
pub fn databases(http: &Http, server: &str, access_token: &str) -> Result<Vec<DatabaseAccess>> {
    let reply = http.get_auth(&format!("{server}/api/v1/databases"), access_token)?;
    match reply.status {
        200 => Ok(reply
            .json::<DatabasesResponse>("the list of databases")?
            .databases),
        401 => Err(refused(
            &reply,
            format!(
                "pyled did not accept your identity token: {}",
                reply.reason()
            ),
        )),
        403 => Err(refused(
            &reply,
            format!("pyled refused to list your databases: {}", reply.reason()),
        )),
        status => Err(refused(
            &reply,
            format!(
                "pyled could not list your databases (HTTP {status}): {}",
                reply.reason()
            ),
        )),
    }
}

/// Generates a key pair here, has pyled sign its CSR for the identity of
/// `access_token`. The private key never leaves this process.
pub fn request_certificate(http: &Http, server: &str, access_token: &str) -> Result<Credentials> {
    issue(
        http,
        server,
        access_token,
        crate::store::KeyStore::from_env()?,
    )
}
pub(crate) fn issue(
    http: &Http,
    server: &str,
    access_token: &str,
    store: crate::store::KeyStore,
) -> Result<Credentials> {
    issue_scoped(http, server, access_token, store, None)
}

pub(crate) fn issue_scoped(
    http: &Http,
    server: &str,
    access_token: &str,
    store: crate::store::KeyStore,
    delegation: Option<pyle_common::identity::Delegation>,
) -> Result<Credentials> {
    let crypto = |e: rcgen::Error| fail(format!("could not generate a key pair: {e}"));
    let key = crate::agent::Key::new(store)?;
    let csr = rcgen::CertificateParams::default()
        .serialize_request(&key)
        .and_then(|csr| csr.pem())
        .map_err(crypto)?;

    let endpoint = format!("{server}/api/v1/certs");
    let mut request = CertRequest {
        delegation,
        csr,
        ttl_secs: None,
        attestation: key.attest(http, server, access_token)?,
        device_capable: true,
        device: None,
    };
    let require_mdm = crate::enterprise::policy()?.require_mdm_cert;
    let mut reply = http.post_json(&endpoint, access_token, &request)?;
    let mut expected = None;
    if reply.status == 202 {
        let challenge: pyle_common::devices::DeviceChallenge = reply.json("device challenge")?;
        let (id, proof) = crate::devices::prove(server, challenge.clone(), &request.csr, store)?;
        expected = Some((challenge.sub, id));
        request.device = Some(proof);
        reply = http.post_json(&format!("{endpoint}/device"), access_token, &request)?;
    } else if require_mdm && reply.status == 200 {
        return Err(fail(
            "machine policy requires an MDM-verified device certificate, but the server did not request device proof",
        ));
    }
    match reply.status {
        200 => {}
        401 => {
            return Err(refused(
                &reply,
                format!(
                    "pyled did not accept your identity token: {}",
                    reply.reason()
                ),
            ));
        }
        403 => {
            return Err(refused(
                &reply,
                format!("pyled refused to issue a certificate: {}", reply.reason()),
            ));
        }
        429 => {
            return Err(refused(
                &reply,
                "too many certificate requests for your account: wait a minute and retry",
            ));
        }
        status => {
            return Err(refused(
                &reply,
                format!(
                    "pyled could not issue a certificate (HTTP {status}): {}",
                    reply.reason()
                ),
            ));
        }
    }
    let response: CertResponse = reply.json("answer from pyled")?;

    // Read the identity from what was actually signed, and catch a clock that
    // is too far off before the first connection does.
    let certificate = TrustStore::from_pems([response.ca_chain.as_str()])
        .and_then(|trust| trust.verify_pem(&response.certificate, SystemTime::now()))
        .map_err(|e| fail(format!("pyled returned an unusable certificate: {e}")))?;

    if certificate.identity.delegation != request.delegation {
        return Err(fail(
            "certificate does not match the requested delegation. Check gateway support",
        ));
    }
    if let Some((sub, id)) = expected
        && (certificate.identity.sub.as_str() != sub
            || certificate.identity.device.as_ref().is_none_or(|d| {
                d.id != id
                    || d.tpm_attested != request.attestation.is_some()
                    || (require_mdm && !d.mdm_verified)
            }))
    {
        return Err(fail("issued certificate does not match device enrollment"));
    }
    Ok(Credentials {
        tls: key.certified(&response.certificate)?,
        key,
        cert_pem: response.certificate,
        ca_pem: response.ca_chain,
        certificate,
    })
}
