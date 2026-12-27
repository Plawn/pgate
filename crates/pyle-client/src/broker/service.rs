use super::*;
use crate::{
    Http, Login, oidc, session,
    tunnel::{ApplicationName, Source, Tunnel},
    unix_secs,
};
use pyle_common::api::ProxyResponse;
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use rustls_platform_verifier::BuilderVerifierExt;
use std::{
    path::Path,
    str::FromStr,
    sync::{Arc, RwLock},
};

/// An explicit executable, database and role. No patterns or default grants.
pub struct Grant {
    exe: ipc::Executable,
    database: DatabaseName,
    role: RoleName,
}
impl FromStr for Grant {
    type Err = String;
    fn from_str(s: &str) -> std::result::Result<Self, String> {
        let (path, scope) = s
            .rsplit_once('=')
            .ok_or("expected /path/app=database:role")?;
        let (db, role) = scope.split_once(':').ok_or("expected database:role")?;
        if db.contains(['*', ':']) || role.contains(['*', ':']) {
            return Err("invalid agent scope".into());
        }
        Ok(Self {
            exe: ipc::Executable::trusted(Path::new(path), "application")
                .map_err(|e| format!("cannot pin {path}: {e}"))?,
            database: DatabaseName::new(db).map_err(|e| e.to_string())?,
            role: RoleName::new(role).map_err(|e| e.to_string())?,
        })
    }
}
pub(super) struct Snapshot {
    pub(super) credentials: session::Credentials,
    pub(super) databases: Vec<DatabaseAccess>,
}
impl Snapshot {
    pub(super) fn expires(&self) -> u64 {
        unix_secs(self.credentials.certificate.not_after)
    }
    pub(super) fn permitted(&self, db: &DatabaseName, role: &RoleName, protocol: Protocol) -> bool {
        let now = unix_secs(SystemTime::now());
        self.expires() > now
            && self.databases.iter().any(|d| {
                d.name == *db
                    && d.roles.contains(role)
                    && d.protocols.contains(&protocol)
                    && d.temporary
                        .iter()
                        .all(|t| t.role != *role || t.expires_at > now)
                    && d.step_up.as_ref().is_none_or(|step| {
                        step.check(&self.credentials.certificate.identity.authentication, now)
                            .is_ok()
                    })
            })
    }
}
type Current = Arc<RwLock<Snapshot>>;
/// A scoped in-memory identity. Agent leases also follow certificate rotation.
pub struct LiveIdentity {
    pub(super) current: Current,
    pub(super) ca: Option<String>,
    pub(super) database: DatabaseName,
    pub(super) role: RoleName,
    pub(super) protocol: Protocol,
}
impl LiveIdentity {
    pub(crate) fn config(&self) -> Result<ClientConfig> {
        let current = self.current.read().map_err(|_| fail("agent stopped"))?;
        if !current.permitted(&self.database, &self.role, self.protocol) {
            return Err(fail("agent access expired"));
        }
        let tls = |_| fail("cannot configure agent TLS");
        let builder = ClientConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(tls)?;
        let builder = if let Some(ca) = &self.ca {
            let mut roots = RootCertStore::empty();
            for pem in CertificateDer::pem_slice_iter(ca.as_bytes()) {
                roots
                    .add(pem.map_err(|_| fail("invalid gateway CA"))?)
                    .map_err(tls)?;
            }
            builder.with_root_certificates(roots)
        } else {
            builder.with_platform_verifier().map_err(tls)?
        };
        Ok(
            builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(
                current.credentials.tls.clone(),
            ))),
        )
    }
}
struct Renewal {
    provider: oidc::Provider,
    client: String,
    token: oidc::Token,
}
impl Renewal {
    async fn maintain(mut self, shared: Arc<Shared>) -> Result<()> {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let state = shared.clone();
            self = tokio::task::spawn_blocking(move || {
                self.refresh(&state)?;
                Ok::<_, crate::Error>(self)
            })
            .await
            .map_err(|_| fail("agent renewal failed"))??;
        }
    }
    fn refresh(&mut self, shared: &Shared) -> Result<()> {
        let http = Http::new();
        let tokens = oidc::refresh(
            &http,
            &self.provider.token_endpoint,
            &self.client,
            self.token.expose(),
        )
        .map_err(|_| fail("agent session ended, sign in again"))?;
        if let Some(new) = tokens.refresh_token {
            self.token = new;
        }
        let databases = session::databases(&http, &shared.server, tokens.access_token.expose())?;
        let renew = shared
            .current
            .read()
            .map_err(|_| fail("agent stopped"))?
            .expires()
            <= unix_secs(SystemTime::now()) + 120;
        let next = if renew {
            Some(session::issue(
                &http,
                &shared.server,
                tokens.access_token.expose(),
                shared.store,
            )?)
        } else {
            None
        };
        let mut current = shared.current.write().map_err(|_| fail("agent stopped"))?;
        if let Some(new) = next {
            if current.credentials.certificate.identity.sub != new.certificate.identity.sub {
                return Err(fail("agent identity changed"));
            }
            current.credentials = new;
        }
        current.databases = databases;
        Ok(())
    }
}
impl Drop for Renewal {
    fn drop(&mut self) {
        if let Some(url) = &self.provider.revocation_endpoint
            && oidc::revoke(&Http::new(), url, &self.client, self.token.expose()).is_err()
        {
            eprintln!("pyle-agent: unable to revoke the login at the identity provider");
        }
    }
}
struct Shared {
    grants: Vec<Grant>,
    current: Current,
    server: String,
    proxy: ProxyResponse,
    store: KeyStore,
    session: String,
}
fn filtered(dbs: &[DatabaseAccess], grants: &[&Grant]) -> Vec<DatabaseAccess> {
    dbs.iter()
        .filter_map(|db| {
            let mut d = db.clone();
            let allowed =
                |r: &RoleName| grants.iter().any(|g| g.database == db.name && g.role == *r);
            d.roles.retain(allowed);
            d.temporary.retain(|t| d.roles.contains(&t.role));
            d.read_only_roles.retain(|r| d.roles.contains(r));
            d.requestable.clear();
            (!d.roles.is_empty()).then_some(d)
        })
        .collect()
}
enum Authorized {
    Access(Access),
    Open(Box<Tunnel>),
}
impl Shared {
    fn authorize(&self, req: Request, app: &ipc::Executable) -> Result<Authorized> {
        let deny = || fail("denied");
        let grants = self
            .grants
            .iter()
            .filter(|g| g.exe.matches(app))
            .collect::<Vec<_>>();
        if grants.is_empty()
            || crate::enterprise::policy()?
                .verify(&app.path, "application")
                .is_err()
        {
            return Err(deny());
        }
        let snapshot = self.current.read().map_err(|_| deny())?;
        let who = &snapshot.credentials.certificate.identity;
        let databases = filtered(&snapshot.databases, &grants);
        if matches!(req, Request::Access) {
            return Ok(Authorized::Access(Access {
                databases,
                username: who.username.to_string(),
                device: who.device.clone(),
                expires: snapshot.expires(),
                key_store: self.store,
                session: self.session.clone(),
            }));
        }
        let Request::Open {
            database,
            role,
            engine,
            protocol,
            session,
        } = req
        else {
            unreachable!()
        };
        if session != self.session
            || !databases
                .iter()
                .any(|db| db.name == database && db.roles.contains(&role) && db.engine == engine)
            || !snapshot.permitted(&database, &role, protocol)
        {
            return Err(deny());
        }
        let (host, port, ca) = match self.proxy.endpoints.get(&protocol) {
            Some(e) => (e.host.clone(), e.port, e.ca.clone()),
            None if protocol == Protocol::Postgres => (
                self.proxy.host.clone(),
                self.proxy.port,
                self.proxy.ca.clone(),
            ),
            None => return Err(deny()),
        };
        let endpoint = session::resolve(&self.server, host, port)?;
        let app = app
            .path
            .file_stem()
            .and_then(|n| n.to_str())
            .unwrap_or("app");
        let label = app
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .take(40)
            .collect::<String>();
        let tunnel = Tunnel {
            database: database.to_string(),
            user: role.to_string(),
            engine,
            protocol,
            host: endpoint.host,
            port: endpoint.port,
            profile_server: self.server.clone(),
            subject: who.sub.clone(),
            source: Source::Agent(LiveIdentity {
                current: self.current.clone(),
                ca,
                database,
                role,
                protocol,
            }),
            local_password: None,
            application: ApplicationName::new(format!("pyle-agent/{label}")).map_err(fail)?,
        };
        Ok(Authorized::Open(Box::new(tunnel)))
    }
    async fn serve(self: Arc<Self>, mut stream: Stream) -> Result<()> {
        let active = tokio::time::timeout(Duration::from_secs(8), async {
            // Pin peer identity immediately upon accept before reading the frame,
            // then re-verify after reading to catch execve() identity switches.
            let peer_before = ipc::peer(&stream).map_err(io);
            let req = read(&mut stream, 4096).await?;
            let peer_after = ipc::peer(&stream).map_err(io);
            // Large signed desktop applications must not block lock notifications.
            let peer = peer_before.and_then(|before| {
                let after = peer_after?;
                if !before.matches(&after) {
                    return Err(fail("peer executable changed during request"));
                }
                Ok(after)
            });
            let answer =
                tokio::task::spawn_blocking(move || peer.and_then(|app| self.authorize(req, &app)))
                    .await
                    .map_err(|_| fail("agent authorization failed"))?;
            let (reply, active) = match answer {
                Err(_) => (Reply::Denied, None),
                Ok(Authorized::Access(info)) => (Reply::Access(info), None),
                Ok(Authorized::Open(tunnel)) => {
                    let c = tunnel.open_private().await?;
                    (
                        Reply::Lease {
                            port: c.endpoint().port(),
                            password: c.password().into(),
                        },
                        Some(c),
                    )
                }
            };
            send(&mut stream, &reply).await?;
            Ok::<_, crate::Error>(active)
        })
        .await
        .map_err(|_| fail("agent request timed out"))??;
        if let Some(lease) = active {
            // EOF, client death or any further byte releases the private listener.
            let _ = stream.read_u8().await;
            drop(lease);
        }
        Ok(())
    }
}

pub struct Agent {
    listener: ipc::Listener,
    shared: Arc<Shared>,
    renewal: Renewal,
    unlock: Unlock,
}
impl Agent {
    /// Complete a fresh PKCE login inside this process. No saved profile or
    /// persistent refresh token is ever created, loaded, or modified.
    pub async fn start(login: Login, grants: Vec<Grant>) -> Result<Self> {
        Self::start_unlocked(login, grants, Unlock::new(false, false).await?).await
    }
    pub async fn start_unlocked(
        login: Login,
        grants: Vec<Grant>,
        mut unlock: Unlock,
    ) -> Result<Self> {
        if grants.is_empty() {
            return Err(fail("no executable grants"));
        }
        let store = KeyStore::from_env()?;
        if store == KeyStore::File {
            return Err(fail("agent does not support file keys"));
        }
        let listener =
            ipc::Listener::bind().map_err(|e| fail(format!("cannot bind agent: {e}")))?;
        // Cancelling a blocking task alone leaves the browser callback alive.
        let lifetime = Arc::new(());
        let alive = Arc::downgrade(&lifetime);
        let exchange = tokio::task::spawn_blocking(move || {
            let (owner, provider, client, tokens) =
                login.exchange_while(|| alive.strong_count() > 0)?;
            if alive.strong_count() == 0 {
                return Err(fail("agent login cancelled"));
            }
            let server = owner.server;
            let renewal = Renewal {
                provider,
                client,
                token: tokens
                    .refresh_token
                    .ok_or_else(|| fail("agent requires a refresh token"))?,
            };
            let http = Http::new();
            let credentials = session::issue(&http, &server, tokens.access_token.expose(), store)?;
            let databases = session::databases(&http, &server, tokens.access_token.expose())?;
            let proxy = session::discover(&http, &server)?;
            let current = Arc::new(RwLock::new(Snapshot {
                credentials,
                databases,
            }));
            let shared = Arc::new(Shared {
                grants,
                current,
                server,
                proxy,
                store,
                session: oidc::random_token(18)?,
            });
            Ok::<_, crate::Error>((shared, renewal))
        });
        let deadline = unlock.deadline(Duration::MAX);
        let (shared, renewal) = tokio::select! {
            biased;
            _=unlock.stopped()=>return Err(fail("session locked during login")),
            _=tokio::time::sleep_until(deadline)=>return Err(fail("user verification expired")),
            res=exchange=>res.map_err(|_|fail("agent login failed"))??,
        };
        drop(lifetime);
        Ok(Self {
            listener,
            shared,
            renewal,
            unlock,
        })
    }
    /// Run until shutdown, a failed renewal or expiry of the agent lifetime.
    pub async fn run(self, stop: impl Future<Output = ()>, lifetime: Duration) -> Result<()> {
        let Self {
            listener,
            shared,
            renewal,
            mut unlock,
        } = self;
        let mut tasks = tokio::task::JoinSet::new();
        tokio::pin!(stop);
        let refresh = renewal.maintain(shared.clone());
        tokio::pin!(refresh);
        let deadline = tokio::time::sleep_until(unlock.deadline(lifetime));
        let locked = unlock.stopped();
        tokio::pin!(locked);
        tokio::pin!(deadline);
        let result = loop {
            tokio::select! {
                biased;
                _ = &mut locked => {
                    eprintln!("pyle-agent: session locked or monitor stopped");
                    break Ok(())
                },
                _ = &mut stop => break Ok(()),
                _ = &mut deadline => break Ok(()),
                result = &mut refresh => break result,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                accepted = listener.accept(), if tasks.len() < 128 => {
                    let stream = accepted.map_err(io)?;
                    let shared = shared.clone();
                    tasks.spawn(async move { let _ = shared.serve(stream).await; });
                }
            }
        };
        drop(listener);
        tasks.shutdown().await;
        result
    }
}
