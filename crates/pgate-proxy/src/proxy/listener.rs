//! The plugin that serves the database listeners next to the HTTP
//! control API, inside the same application lifecycle.

use pgate_common::{Protocol, api::EndpointInfo};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use r2e::prelude::*;
use r2e::r2e_executor::{ExecutorConfig, PoolExecutor, RejectedError};
use r2e::rt::CancelToken;
use r2e::rt::stream::StreamExt;

use crate::audit::Audit;
use crate::ca::UserCa;
use crate::config::PgateSettings;
use crate::locks::Locks;
use crate::pg::session::{self, SessionContext};
use crate::pg::tls::PgTls;
use crate::pg::upstream::Targets;
use crate::policy::Policy;
use crate::recording::Recordings;
use crate::sessions::Sessions;

/// Connections that may be in their handshake, or being told why they are
/// refused, on top of `max_sessions` authenticated sessions.
const HANDSHAKE_HEADROOM: u64 = 64;

/// Diagnostic owner of the PG socket (namespaces it under `r2e dev`).
const OWNER: &str = "pgate-pg";

/// Read-only view of the listener, for the control API and for tests.
#[derive(Clone, Default)]
pub struct PgListenerHandle {
    ports: BTreeMap<Protocol, (EndpointInfo, Arc<OnceLock<SocketAddr>>)>,
}

impl PgListenerHandle {
    /// The bound address, once the port is serving. With `listen: …:0` this is
    /// where the kernel-assigned port shows up.
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.ports.get(&Protocol::Postgres)?.1.get().copied()
    }
    pub fn endpoints(&self) -> BTreeMap<Protocol, EndpointInfo> {
        self.ports
            .iter()
            .map(|(p, (info, addr))| {
                let mut info = info.clone();
                if info.port == 0
                    && let Some(bound) = addr.get()
                {
                    info.port = bound.port()
                }
                (*p, info)
            })
            .collect()
    }
}

/// The pool PG connections run on.
///
/// Its own `PoolExecutor`, not the shared one: a session lives for hours, and
/// on the shared pool `max_sessions` long-lived sessions would starve scheduler
/// ticks and background services of permits. A newtype because beans are
/// resolved by type and `PoolExecutor` is already the shared pool.
#[derive(Clone)]
pub struct SessionPool {
    pool: PoolExecutor,
    context: Arc<SessionContext>,
}

impl SessionPool {
    /// Connections being served, handshakes included.
    pub fn running(&self) -> u64 {
        self.pool.metrics().running
    }

    /// Authenticated sessions, the ones `max_sessions` bounds.
    pub fn active_sessions(&self) -> u64 {
        self.context.active_sessions()
    }
}

/// The two sides of the TLS handshake on the database port: what the proxy
/// presents, what it accepts from clients. One bean, a plugin taking eight
/// dependencies at most.
#[derive(Clone)]
pub struct Certificates {
    tls: PgTls,
    ca: UserCa,
}

#[producer]
pub async fn pair_certificates(tls: PgTls, ca: UserCa) -> Certificates {
    Certificates { tls, ca }
}

/// What is kept of the sessions: the audit trail and the recordings. One
/// bean, for the same reason.
#[derive(Clone)]
pub struct Trails {
    audit: Audit,
    recordings: Recordings,
}

#[producer]
pub async fn pair_trails(audit: Audit, recordings: Recordings) -> Trails {
    Trails { audit, recordings }
}

pub struct PgListener;

impl Plugin for PgListener {
    type Provided = (PgListenerHandle, SessionPool);
    type Deps = (
        PgateSettings,
        StopHandle,
        Certificates,
        Locks,
        Targets,
        Policy,
        Sessions,
        Trails,
    );
    type Config = ();
    type Controllers = ();

    async fn build(
        self,
        (settings, stop, Certificates { tls, ca }, locks, targets, policy, sessions, trails): Self::Deps,
        _config: Option<()>,
        ctx: &mut PluginBuildContext,
    ) -> Result<Self::Provided, PluginBuildError> {
        let Trails { audit, recordings } = trails;
        let listeners = settings.ports().map_err(BootError::from)?;
        let resync = settings.store.resync_interval();
        let revocation = (locks.clone(), sessions.clone(), policy.grants().clone());
        crate::metrics::expose(&locks);
        let mut handle = PgListenerHandle::default();
        let mut all = Vec::new();
        for (protocol, listener) in listeners {
            let tls = if all.is_empty() {
                tls.clone()
            } else {
                crate::pg::tls::listener_tls(&listener, protocol)?
            };
            let address = Arc::new(OnceLock::new());
            handle.ports.insert(
                protocol,
                (
                    EndpointInfo {
                        host: listener.public_host.clone(),
                        port: listener
                            .public_port
                            .or_else(|| listener.listen.rsplit(':').next()?.parse().ok())
                            .unwrap_or_default(),
                        ca: tls.ca_pem().map(str::to_owned),
                    },
                    address.clone(),
                ),
            );
            let pool = SessionPool {
                pool: PoolExecutor::new(ExecutorConfig {
                    max_concurrent: listener.max_sessions.saturating_add(HANDSHAKE_HEADROOM),
                    // No queue: a connection that cannot run now is refused, not
                    // parked holding a socket.
                    queue_capacity: 0,
                    shutdown_timeout: listener.shutdown_timeout(),
                }),
                context: Arc::new(
                    SessionContext::new(
                        tls,
                        ca.clone(),
                        locks.clone(),
                        targets.clone(),
                        policy.clone(),
                        sessions.clone(),
                        &listener,
                    )
                    .with_recordings(recordings.clone()),
                ),
            };

            all.push((protocol, listener, pool, address));
        }
        let pool = all[0].2.clone();
        let serve_pool = pool.clone();
        ctx.on_serve_each_cycle(move |serve| {
            let shutdown = serve.shutdown_token();

            serve.track_named(
                "policy reload",
                crate::policy::reload_on_sighup(policy, shutdown.clone()),
            );
            let (locks, sessions, grants) = revocation.clone();
            // Outlives `shutdown`: the sessions that are draining can still be
            // revoked, killed or cancelled from another instance.
            let drained = CancelToken::new();
            let cancels = serve_pool.context.cancels();
            // Stops last: the end of the draining sessions is written too.
            serve.track_named("audit", audit.clone().run(drained.clone()));
            serve.track_named(
                "revocation sync",
                crate::revocation::run(locks, sessions, grants, cancels, resync, drained.clone()),
            );
            use std::sync::atomic::{AtomicUsize, Ordering};
            let remaining = Arc::new(AtomicUsize::new(all.len()));
            for (protocol, listener, serve_pool, address) in all {
                let owner = match protocol {
                    Protocol::Mysql => "pgate-mysql",
                    Protocol::ClickhouseHttp => "pgate-clickhouse",
                    Protocol::ClickhouseNative => "pgate-native",
                    _ => OWNER,
                };
                let bind = serve.bind_tcp(owner, &listener.listen);
                let shutdown = shutdown.clone();
                let stop = stop.clone();
                let remaining = remaining.clone();
                let drained = drained.clone();
                serve.track_named(owner, async move {
                    let bound = match bind.await {
                        Ok(bound) => bound,
                        Err(error) => {
                            // A proxy without its database port is not a degraded
                            // proxy, it is a broken one: stop the whole process.
                            tracing::error!(listen = %listener.listen, %error, "cannot bind the database port");
                            if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                        drained.cancel();
                    }
                            stop.stop();
                            return;
                        }
                    };
                    if let Ok(addr) = bound.listener.local_addr() {
                        let _ = address.set(addr);
                        tracing::info!(%addr, ?protocol, "database port listening");
                    }

                    // Ends when the drain begins: no connection is accepted after.
                    let mut incoming = bound.into_incoming(shutdown.clone());
                    while let Some(accepted) = incoming.next().await {
                        let stream = match accepted {
                            Ok(stream) => stream,
                            Err(error) => {
                                tracing::warn!(%error, "accept failed on the database port");
                                continue;
                            }
                        };
                        let Ok(peer) = stream.peer_addr() else { continue };
                        let context = serve_pool.context.clone();
                        let token = shutdown.clone();
                        let session = async move {
                            if protocol == Protocol::Postgres {
                                session::run(context, stream, peer, token).await
                            } else {
                                crate::proxy::serve(protocol, context, stream, peer, token).await
                            }
                        };
                        match serve_pool.pool.try_submit(session) {
                            Ok(_) => {}
                            Err(RejectedError::Shutdown) => break,
                            Err(error) => {
                                tracing::warn!(%peer, %error, "database connection dropped: too many connections");
                            }
                        }
                    }
                    drop(incoming);

                    // Sessions observe `shutdown` themselves and end on their own
                    // once the drain delay is over; this bounds how long they get
                    // after that. The tracked task ends only once they are gone,
                    // so the process never exits under a live session.
                    let running = serve_pool.running();
                    if running > 0 {
                        tracing::info!(
                            running,
                            drain = ?listener.drain_timeout(),
                            "database port closed to new connections, draining the open sessions"
                        );
                    }
                    let timeout = listener.drain_timeout() + listener.shutdown_timeout();
                    let emptied = serve_pool.pool.shutdown_graceful(timeout).await;
                    if remaining.fetch_sub(1, Ordering::AcqRel) == 1 {
                        drained.cancel();
                    }
                    if !emptied {
                        tracing::warn!(
                            ?timeout,
                            running = serve_pool.running(),
                            "database sessions still open after the shutdown timeout, dropping them"
                        );
                    }
                    tracing::info!("database port closed");
                });
            }
        });

        Ok((handle, pool))
    }
}
