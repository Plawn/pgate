//! Async facade. Blocking OIDC, filesystem and keyring operations run off the host runtime.
use super::*;
use callback::Callback;
use error::{fail_as, refused};
use oidc::{Demand, Pkce, Provider, Tokens};
use pyle_common::{
    DatabaseName, RoleName,
    api::{AccessRequest, AccessRequestsResponse, DatabaseAccess, NewAccessRequest},
};
use std::time::{Duration, SystemTime};
use store::{Home, is_valid_profile_name};
use tunnel::{ApplicationName, Connection, Tunnel};

#[derive(Clone)]
pub struct PyleClient {
    profile: String,
    pub(crate) server: String,
}
pub struct Login {
    client: PyleClient,
    provider: Provider,
    client_id: String,
    callback: Callback,
    pkce: Pkce,
    state: String,
    url: String,
}
#[derive(Clone)]
pub struct Session {
    client: PyleClient,
    pub profile: Profile,
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| fail(e.to_string()))?
}
fn dir(name: &str) -> Result<ProfileDir> {
    if !is_valid_profile_name(name) {
        return Err(fail("invalid profile name"));
    }
    Ok(Home::locate()?.profile(name))
}
fn missing() -> Error {
    fail_as(ErrorKind::NotLoggedIn, "sign in to pyle")
}
/// Local deletion succeeded even when the identity provider was unreachable.
pub struct Logout {
    pub server: String,
    pub revocation_error: Option<Error>,
}

/// Blocking logout shared by desktop and CLI. Missing profiles return None.
pub fn logout_profile(home: &Home, name: &str) -> Result<Option<Logout>> {
    if !is_valid_profile_name(name) {
        return Err(fail("invalid profile name"));
    }
    let dir = home.profile(name);
    let _guard = dir.lock()?;
    let Some(profile) = dir.load()? else {
        // Nothing usable, but a half-written directory may remain.
        dir.delete(None)?;
        return Ok(None);
    };

    // End the session at the identity provider first: once the local token is
    // gone nobody can revoke it any more.
    let revoked = match (
        dir.load_refresh_token(&profile),
        &profile.revocation_endpoint,
    ) {
        (Some(token), Some(endpoint)) => {
            oidc::revoke(&Http::new(), endpoint, &profile.client_id, token.expose())
        }
        (None, _) => Ok(()),
        (Some(_), None) => Err(fail("the identity provider has no revocation endpoint")),
    };

    dir.delete(Some(&profile))?;
    if home.current().as_deref() == Some(dir.name.as_str()) {
        home.clear_current();
    }
    Ok(Some(Logout {
        server: profile.server,
        revocation_error: revoked.err(),
    }))
}

impl PyleClient {
    /// Remove a named local profile and attempt to revoke its refresh token.
    /// This does not terminate existing database sessions.
    pub async fn logout(profile: &str) -> Result<Logout> {
        let name = profile.to_owned();
        blocking(move || logout_profile(&Home::locate()?, &name)?.ok_or_else(missing)).await
    }

    pub fn new(server: &str, profile: &str) -> Result<Self> {
        let (url, server) = normalize_server(server)?;
        if url.scheme() != "https"
            && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
        {
            return Err(fail("HTTPS required"));
        }
        dir(profile)?;
        Ok(Self {
            profile: profile.into(),
            server,
        })
    }
    pub fn saved(profile: &str) -> Result<Self> {
        let p = dir(profile)?.load()?.ok_or_else(missing)?;
        Self::new(&p.server, profile)
    }
    pub async fn begin_login(&self, demand: Demand) -> Result<Login> {
        let client = self.clone();
        blocking(move || {
            let http = Http::new();
            let auth = session::auth_config(&http, &client.server)?;
            let provider = oidc::discover(&http, &auth.issuer)?;
            let callback = Callback::bind()?;
            let pkce = Pkce::generate()?;
            let state = oidc::random_token(24)?;
            let client_id = auth.client_id;
            let url = oidc::authorize_url(
                &provider,
                &client_id,
                &callback.redirect_uri(),
                &state,
                &pkce,
                &demand,
            )?;
            if !url.starts_with("https://") && !url.starts_with("http://") {
                return Err(fail("invalid authorization URL"));
            }
            Ok(Login {
                client,
                provider,
                client_id,
                callback,
                pkce,
                state,
                url,
            })
        })
        .await
    }
    pub async fn device_login(
        &self,
        demand: Demand,
        show: impl FnOnce(&oidc::DevicePrompt) + Send + 'static,
    ) -> Result<Session> {
        let client = self.clone();
        blocking(move || {
            let h = Http::new();
            let auth = session::auth_config(&h, &client.server)?;
            let p = oidc::discover(&h, &auth.issuer)?;
            let tokens = oidc::device_login(&h, &p, &auth.client_id, &demand, show)?;
            client.save(p, auth.client_id, tokens)
        })
        .await
    }
    fn save(self, p: Provider, client_id: String, tokens: Tokens) -> Result<Session> {
        let dir = dir(&self.profile)?;
        let h = Http::new();
        let cred = session::request_certificate(&h, &self.server, tokens.access_token.expose())?;
        let databases = session::databases(&h, &self.server, tokens.access_token.expose())?;
        let mut profile = Profile {
            server: self.server.clone(),
            issuer: p.issuer,
            client_id,
            token_endpoint: p.token_endpoint,
            revocation_endpoint: p.revocation_endpoint,
            identity: cred.certificate.identity.clone(),
            serial: String::new(),
            not_after: 0,
            token_store: store::TokenStore::File,
            pg: None,
            endpoints: Default::default(),
            databases,
            generation: None,
            key_store: Default::default(),
            token_key: None,
        };
        let _guard = dir.lock()?;
        let previous = dir.load()?;
        if previous.as_ref().is_some_and(|p| p.server != self.server) {
            return Err(fail("this profile belongs to another server"));
        }
        store_login(
            &h,
            &dir,
            &mut profile,
            previous.as_ref(),
            &cred,
            tokens.refresh_token.as_ref().map(|t| t.expose()),
            TokenStorePreference::from_env()?,
        )?;
        Ok(Session {
            client: self,
            profile,
        })
    }
    pub async fn session(&self) -> Result<Session> {
        let client = self.clone();
        blocking(move || {
            let dir = dir(&client.profile)?;
            let _guard = dir.lock()?;
            let mut profile = dir
                .load()?
                .filter(|p| p.server == client.server)
                .ok_or_else(missing)?;
            let http = Http::new();
            let token = session::refresh_locked(&http, &dir, &mut profile)?;
            profile.databases = session::databases(&http, &client.server, token.expose())?;
            if profile.not_after <= unix_secs(SystemTime::now()) + 60
                || profile.endpoints.is_empty()
            {
                let previous = profile.clone();
                let cred =
                    session::issue(&http, &client.server, token.expose(), profile.key_store)?;
                let refresh = dir.load_refresh_token(&profile);
                store_login(
                    &http,
                    &dir,
                    &mut profile,
                    Some(&previous),
                    &cred,
                    refresh.as_ref().map(|t| t.expose()),
                    match previous.token_store {
                        store::TokenStore::File => TokenStorePreference::File,
                        store::TokenStore::Keyring => TokenStorePreference::Keyring,
                    },
                )?;
            } else {
                dir.save(&profile)?
            }
            Ok(Session { client, profile })
        })
        .await
    }
}
impl Login {
    pub fn authorization_url(&self) -> &str {
        &self.url
    }
    pub async fn complete(self) -> Result<Session> {
        blocking(move || {
            let (client, provider, client_id, tokens) = self.exchange()?;
            client.save(provider, client_id, tokens)
        })
        .await
    }
    pub(crate) fn exchange(self) -> Result<(PyleClient, Provider, String, Tokens)> {
        self.exchange_while(|| true)
    }
    pub(crate) fn exchange_while(
        self,
        active: impl Fn() -> bool,
    ) -> Result<(PyleClient, Provider, String, Tokens)> {
        let redirect = self.callback.redirect_uri();
        let code = self
            .callback
            .wait_while(&self.state, Duration::from_secs(180), &active)?;
        if !active() {
            return Err(fail("login cancelled"));
        }
        let tokens = oidc::exchange_code(
            &Http::new(),
            &self.provider,
            &self.client_id,
            &code,
            &redirect,
            &self.pkce,
        )?;
        Ok((self.client, self.provider, self.client_id, tokens))
    }
}
impl Session {
    pub fn databases(&self) -> &[DatabaseAccess] {
        &self.profile.databases
    }
    /// Device bound to this session by the issuing CA, if enabled.
    pub fn device(&self) -> Option<&pyle_common::devices::DeviceBinding> {
        self.profile.identity.device.as_ref()
    }

    /// The caller's enrolled devices across all their workstations.
    pub async fn devices(&self) -> Result<pyle_common::devices::Inventory> {
        let mut p = self.profile.clone();
        let name = self.client.profile.clone();
        blocking(move || {
            let h = Http::new();
            let token = session::access_token(&h, &dir(&name)?, &mut p)?;
            let reply = h.get_auth(&format!("{}/api/v1/devices", p.server), token.expose())?;
            if !reply.is_success() {
                return Err(refused(&reply, reply.reason()));
            }
            reply.json("device inventory")
        })
        .await
    }

    /// The caller's own requests, most recent first.
    pub async fn requests(&self) -> Result<Vec<AccessRequest>> {
        let mut p = self.profile.clone();
        let name = self.client.profile.clone();
        blocking(move || {
            let h = Http::new();
            let token = session::access_token(&h, &dir(&name)?, &mut p)?;
            let reply = h.get_auth(&format!("{}/api/v1/requests", p.server), token.expose())?;
            if !reply.is_success() {
                return Err(refused(&reply, reply.reason()));
            }
            Ok(reply
                .json::<AccessRequestsResponse>("access requests")?
                .requests)
        })
        .await
    }
    pub async fn request(&self, request: NewAccessRequest) -> Result<AccessRequest> {
        let mut p = self.profile.clone();
        let name = self.client.profile.clone();
        blocking(move || {
            let h = Http::new();
            let token = session::access_token(&h, &dir(&name)?, &mut p)?;
            let reply = h.post_json(
                &format!("{}/api/v1/requests", p.server),
                token.expose(),
                &request,
            )?;
            if !reply.is_success() {
                return Err(refused(&reply, reply.reason()));
            }
            reply.json("access request")
        })
        .await
    }
    pub async fn connect(
        &self,
        target: &DatabaseName,
        role: &RoleName,
        application: &str,
    ) -> Result<Connection> {
        self.connect_via(target, role, application, None).await
    }
    pub async fn connect_via(
        &self,
        target: &DatabaseName,
        role: &RoleName,
        application: &str,
        protocol: Option<pyle_common::Protocol>,
    ) -> Result<Connection> {
        let direct = self.resolve(target, role, protocol)?;
        let endpoint = direct.endpoint;
        let protocol = direct.protocol;
        Tunnel {
            protocol,
            source: dir(&self.client.profile)?.into(),
            host: endpoint.host,
            port: endpoint.port,
            database: target.to_string(),
            user: role.to_string(),
            application: ApplicationName::new(application).map_err(fail)?,
            engine: direct.engine,
            local_password: None,
            profile_server: self.profile.server.clone(),
            subject: self.profile.identity.sub.clone(),
        }
        .open_private()
        .await
    }
}

/// For drivers with native support for client certificate authentication.
/// Files belong to the current profile generation. Resolve again after renewal.
pub struct DirectConnection {
    pub engine: pyle_common::Engine,
    pub protocol: pyle_common::Protocol,
    pub endpoint: store::PgEndpoint,
    pub database: DatabaseName,
    pub role: RoleName,
    pub certificate: std::path::PathBuf,
    pub private_key: std::path::PathBuf,
    pub server_ca: Option<std::path::PathBuf>,
}

impl Session {
    pub fn direct(
        &self,
        target: &DatabaseName,
        role: &RoleName,
        protocol: Option<pyle_common::Protocol>,
    ) -> Result<DirectConnection> {
        self.profile.key_store.require_direct()?;
        self.resolve(target, role, protocol)
    }
    fn resolve(
        &self,
        target: &DatabaseName,
        role: &RoleName,
        protocol: Option<pyle_common::Protocol>,
    ) -> Result<DirectConnection> {
        let dir = dir(&self.client.profile)?;
        let current = dir.load()?.ok_or_else(missing)?;
        if current.server != self.profile.server
            || current.serial != self.profile.serial
            || current.identity.sub != self.profile.identity.sub
            || current.generation != self.profile.generation
            || current.key_store != self.profile.key_store
        {
            return Err(fail("profile changed, refresh the session"));
        }
        if current.not_after <= unix_secs(SystemTime::now()) {
            return Err(fail_as(
                ErrorKind::CertificateExpired,
                "certificate expired",
            ));
        }
        let db = self
            .databases()
            .iter()
            .find(|d| d.name == *target && d.roles.contains(role))
            .ok_or_else(|| fail_as(ErrorKind::Denied, "access denied"))?;
        if db.step_up.as_ref().is_some_and(|s| {
            s.check(
                &self.profile.identity.authentication,
                unix_secs(SystemTime::now()),
            )
            .is_err()
        }) {
            return Err(fail_as(ErrorKind::StepUp, "step-up required"));
        }
        let protocol = protocol.unwrap_or_else(|| db.engine.default_protocol());
        if !db.protocols.contains(&protocol) {
            return Err(fail("protocol unavailable for this database"));
        }
        let endpoint = self.profile.endpoint(protocol)?;
        Ok(DirectConnection {
            engine: db.engine,
            protocol,
            endpoint,
            database: target.clone(),
            role: role.clone(),
            certificate: dir.cert_path(&current),
            private_key: dir.key_path(&current),
            server_ca: dir.endpoint_ca(&current, protocol),
        })
    }
}
