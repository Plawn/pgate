//! r2e Plugin serving the native SSH bastion port (`pgate.ssh.listener`).

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use pgate_common::ssh::SshEndpointInfo;
use r2e::prelude::*;
use r2e::r2e_executor::{ExecutorConfig, PoolExecutor, RejectedError};
use r2e::rt::CancelToken;
use r2e::rt::stream::StreamExt;
use russh::server::{self, Config};
use russh::{Disconnect, MethodKind, MethodSet};

use super::authorize::{SshContext, finish_session, wait_stop};
use super::ca::SshCa;
use super::catalog::SshCatalog;
use super::policy::SshPolicy;
use super::server::BastionHandler;
use crate::config::PgateSettings;
use crate::locks::Locks;
use crate::recording::Recordings;
use crate::sessions::Sessions;

const HANDSHAKE_HEADROOM: u64 = 64;
const OWNER: &str = "pgate-ssh";

/// Read-only handle to the SSH bastion listener, for `GET /api/v1/proxy` and tests.
#[derive(Clone, Default)]
pub struct SshListenerHandle {
    info: Option<(SshEndpointInfo, Arc<OnceLock<SocketAddr>>)>,
}

impl SshListenerHandle {
    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.info.as_ref()?.1.get().copied()
    }

    pub fn endpoint(&self) -> Option<SshEndpointInfo> {
        let (info, addr) = self.info.as_ref()?;
        let mut info = info.clone();
        if info.port == 0
            && let Some(bound) = addr.get()
        {
            info.port = bound.port();
        }
        Some(info)
    }
}

pub struct SshListener;

impl Plugin for SshListener {
    type Provided = (SshListenerHandle,);
    type Deps = (
        PgateSettings,
        StopHandle,
        SshCa,
        SshCatalog,
        SshPolicy,
        Locks,
        Sessions,
        Recordings,
    );
    type Config = ();
    type Controllers = ();

    async fn build(
        self,
        (settings, stop, ca, catalog, policy, locks, sessions, recordings): Self::Deps,
        _config: Option<()>,
        ctx: &mut PluginBuildContext,
    ) -> Result<Self::Provided, PluginBuildError> {
        let Some(loaded_ca) = ca.get().cloned() else {
            return Ok((SshListenerHandle::default(),));
        };
        let listener_cfg = settings.ssh.listener.clone();
        let addr_cell = Arc::new(OnceLock::new());
        let port = listener_cfg
            .public_port
            .or_else(|| listener_cfg.listen.rsplit(':').next()?.parse().ok())
            .unwrap_or_default();
        let handle = SshListenerHandle {
            info: Some((
                SshEndpointInfo {
                    host: listener_cfg.public_host.clone(),
                    port,
                    host_key: Some(loaded_ca.bastion_public_key.clone()),
                    host_ca: loaded_ca.host_ca_public_key.clone(),
                },
                addr_cell.clone(),
            )),
        };

        let mut methods = MethodSet::empty();
        methods.push(MethodKind::PublicKey);
        let mut server_config = Config::default();
        server_config.auth_rejection_time = std::time::Duration::from_millis(500);
        server_config.auth_rejection_time_initial = Some(std::time::Duration::from_millis(0));
        server_config.methods = methods;
        server_config.keys = vec![loaded_ca.bastion_host_key.clone()];
        if let Some(cert) = &loaded_ca.bastion_host_cert {
            server_config.certificates.push(cert.clone());
        }
        let server_config = Arc::new(server_config);

        let ssh_ctx = Arc::new(SshContext {
            ca,
            catalog,
            policy,
            locks,
            sessions,
            recordings,
            proxy_protocol: listener_cfg.proxy_protocol,
            handshake_timeout: listener_cfg.handshake_timeout(),
            drain_timeout: listener_cfg.drain_timeout(),
        });
        let pool = PoolExecutor::new(ExecutorConfig {
            max_concurrent: listener_cfg
                .max_sessions
                .saturating_add(HANDSHAKE_HEADROOM),
            queue_capacity: 0,
            shutdown_timeout: listener_cfg.shutdown_timeout(),
        });

        ctx.on_serve_each_cycle(move |serve| {
            let shutdown = serve.shutdown_token();
            let bind = serve.bind_tcp(OWNER, &listener_cfg.listen);
            let stop = stop.clone();
            let pool = pool.clone();
            let ssh_ctx = ssh_ctx.clone();
            let server_config = server_config.clone();
            let addr_cell = addr_cell.clone();
            let listen_str = listener_cfg.listen.clone();
            let drain_timeout = listener_cfg.drain_timeout();
            let shutdown_timeout = listener_cfg.shutdown_timeout();

            serve.track_named(OWNER, async move {
                let bound = match bind.await {
                    Ok(bound) => bound,
                    Err(error) => {
                        tracing::error!(listen = %listen_str, %error, "cannot bind the SSH bastion port");
                        stop.stop();
                        return;
                    }
                };
                if let Ok(addr) = bound.listener.local_addr() {
                    let _ = addr_cell.set(addr);
                    tracing::info!(%addr, "SSH bastion listening");
                }
                let mut incoming = bound.into_incoming(shutdown.clone());
                while let Some(accepted) = incoming.next().await {
                    let stream = match accepted {
                        Ok(s) => s,
                        Err(error) => {
                            tracing::warn!(%error, "accept failed on SSH bastion port");
                            continue;
                        }
                    };
                    let Ok(peer) = stream.peer_addr() else {
                        continue;
                    };
                    let ctx = ssh_ctx.clone();
                    let cfg = server_config.clone();
                    let token = shutdown.clone();
                    let task = run_connection(ctx, cfg, stream, peer, token);
                    match pool.try_submit(task) {
                        Ok(_) => {}
                        Err(RejectedError::Shutdown) => break,
                        Err(error) => {
                            tracing::warn!(%peer, %error, "SSH connection dropped: too many connections");
                        }
                    }
                }
                drop(incoming);
                let _ = pool.shutdown_graceful(drain_timeout + shutdown_timeout).await;
                tracing::info!("SSH bastion port closed");
            });
        });

        Ok((handle,))
    }
}

async fn run_connection(
    ctx: Arc<SshContext>,
    config: Arc<Config>,
    mut stream: tokio::net::TcpStream,
    peer: SocketAddr,
    shutdown: CancelToken,
) {
    let client_addr = if ctx.proxy_protocol {
        match tokio::time::timeout(
            ctx.handshake_timeout,
            crate::proxy::proxy_protocol::read_header(&mut stream),
        )
        .await
        {
            Ok(Ok(Some(addr))) => addr,
            Ok(Ok(None)) => peer,
            _ => return,
        }
    } else {
        peer
    };

    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let handler = BastionHandler::new(ctx.clone(), client_addr, started_tx);
    let session = match server::run_stream(config, stream, handler).await {
        Ok(s) => s,
        Err(error) => {
            tracing::debug!(peer = %client_addr, %error, "SSH handshake failed");
            return;
        }
    };
    let handle = session.handle();
    let mut session_task = tokio::spawn(session);

    let mut access = tokio::select! {
        res = started_rx => match res {
            Ok(access) => access,
            Err(_) => return,
        },
        _ = &mut session_task => return,
    };

    let reason = tokio::select! {
        _ = &mut session_task => "client_closed",
        reason = wait_stop(&mut access.open, access.expires, &shutdown, ctx.drain_timeout) => {
            let _ = handle.disconnect(Disconnect::ByApplication, reason.to_owned(), "en".into()).await;
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), &mut session_task).await;
            reason
        }
    };

    let recorder = access.info.recorder.clone();
    drop(access.info);
    finish_session(&access.start, access.open, recorder, reason).await;
}
