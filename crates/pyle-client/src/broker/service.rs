//! Agent login, renewal, IPC handling and shutdown.
use super::{
    access::{Authorized, Shared},
    delegation::Delegator,
    live::Snapshot,
    *,
};
use crate::{Http, Login, oidc, session, unix_secs};
use std::sync::Arc;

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
            let previous = &current.credentials.certificate.identity;
            let next = &new.certificate.identity;
            if previous.sub != next.sub
                || (shared.delegator.is_some() && previous.device != next.device)
            {
                return Err(fail("agent identity changed"));
            }
            current.credentials = new;
        }
        if let Some(delegator) = &shared.delegator {
            delegator.rotate(tokens.access_token)?;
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

impl Shared {
    async fn serve(self: Arc<Self>, mut stream: Stream) -> Result<()> {
        let peer = ipc::peer(&stream).map_err(io);
        let req = tokio::time::timeout(Duration::from_secs(8), read::<Request>(&mut stream, 4096))
            .await
            .map_err(|_| fail("agent request timed out"))??;
        let answer = tokio::time::timeout(Duration::from_secs(115), async {
            let app = peer?;
            app.recheck(&stream)?;
            // Signature checks and device proofs must not block lock notifications.
            let state = self.clone();
            let (app, answer) = tokio::task::spawn_blocking(move || {
                let answer = state.authorize(req, &app);
                (app, answer)
            })
            .await
            .map_err(|_| fail("agent authorization failed"))?;
            let open = match answer? {
                Authorized::Access(info) => return Ok((Reply::Access(info), None)),
                Authorized::Open(open) => open,
            };
            if let Some(delegator) = &self.delegator {
                tokio::select! {
                    biased;
                    _ = stream.read_u8() => return Err(fail("agent client disconnected")),
                    result = delegator.confirm(&app, &open.database, &open.role) => result?,
                }
            }
            app.recheck(&stream)?;
            let (tunnel, lifetime) = tokio::task::spawn_blocking(move || self.tunnel(open))
                .await
                .map_err(|_| fail("agent authorization failed"))??;
            app.recheck(&stream)?;
            let c = tunnel.open_private().await?;
            Ok::<_, crate::Error>((
                Reply::Lease {
                    port: c.endpoint().port(),
                    password: c.password().into(),
                },
                Some((c, lifetime)),
            ))
        })
        .await;
        let (reply, active) = match answer {
            Ok(Ok(reply)) => reply,
            _ => (Reply::Denied, None),
        };
        tokio::time::timeout(Duration::from_secs(3), send(&mut stream, &reply))
            .await
            .map_err(|_| fail("agent response timed out"))??;
        if let Some((lease, lifetime)) = active {
            // A delegated lease never rolls over to a fresh or parent certificate.
            if let Some(deadline) = lifetime {
                let _ = tokio::time::timeout_at(deadline, stream.read_u8()).await;
            } else {
                let _ = stream.read_u8().await;
            }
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
    pub async fn start_unlocked(login: Login, grants: Vec<Grant>, unlock: Unlock) -> Result<Self> {
        Self::start_with_delegation(login, grants, unlock, false).await
    }
    /// Require one server-scoped certificate per lease. Machine policy can
    /// enable this mode even for callers of the legacy constructors.
    pub async fn start_with_delegation(
        login: Login,
        grants: Vec<Grant>,
        mut unlock: Unlock,
        delegate: bool,
    ) -> Result<Self> {
        let delegate = delegate || crate::enterprise::policy()?.require_agent_delegation;
        let verify = unlock.verify;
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
            let current = Snapshot {
                credentials,
                databases,
            }
            .shared();
            let shared = Arc::new(Shared {
                delegator: delegate.then(|| Delegator::new(tokens.access_token, verify)),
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
