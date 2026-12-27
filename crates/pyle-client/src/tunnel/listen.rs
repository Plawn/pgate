//! The local port of a tunnel: opened, then served until the process ends.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::runtime::Runtime;

use super::Tunnel;
use crate::error::{Result, fail};

/// What the tunnels run on: one thread is enough to relay.
pub fn runtime() -> Result<Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| fail(format!("cannot start the tunnel: {e}")))
}

/// A tunnel whose local port is open: clients may connect, and are served
/// once [`Listening::relay`] runs.
pub struct Listening {
    listener: TcpListener,
    tunnel: Arc<Tunnel>,
    local: SocketAddr,
}

impl Listening {
    pub async fn open(mut tunnel: Tunnel, bind: SocketAddr) -> Result<Self> {
        // Every TCP listener gets a fresh secret. In-memory duplex streams
        // used internally by the query engine never bind a socket.
        tunnel.local_password = Some(crate::oidc::random_token(32)?.into());
        let listener = TcpListener::bind(bind).await.map_err(|e| {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                fail(format!(
                    "{bind} is already in use: pick another port with --port"
                ))
            } else {
                fail(format!("cannot listen on {bind}: {e}"))
            }
        })?;
        let local = listener
            .local_addr()
            .map_err(|e| fail(format!("cannot listen on {bind}: {e}")))?;
        Ok(Self {
            listener,
            tunnel: Arc::new(tunnel),
            local,
        })
    }

    pub fn password(&self) -> &str {
        self.tunnel
            .local_password
            .as_ref()
            .map(secrecy::ExposeSecret::expose_secret)
            .expect("authenticated TCP listener")
    }

    /// The address clients connect to.
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// Relays every client, until the process ends.
    pub async fn relay(self) -> Infallible {
        const MAX_CONCURRENT: usize = 256;
        let slots = std::sync::Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT));
        let mut connections = tokio::task::JoinSet::new();
        loop {
            while connections.try_join_next().is_some() {}
            let Ok(permit) = slots.clone().acquire_owned().await else {
                unreachable!("semaphore is never closed");
            };
            let (stream, _peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(_error) => {
                    // Out of file descriptors, typically: let some close.
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let tunnel = self.tunnel.clone();
            connections.spawn(async move {
                let _permit = permit;
                let _ = tunnel.serve(stream).await;
            });
        }
    }
}

/// Listens on `bind` and relays until the process is interrupted.
/// `announce` is called once the port is open, with its address.
pub fn run(
    tunnel: Tunnel,
    bind: SocketAddr,
    announce: impl FnOnce(SocketAddr, &str) -> Result<()>,
) -> Result<()> {
    runtime()?.block_on(async {
        let listening = Listening::open(tunnel, bind).await?;
        announce(listening.local(), listening.password())?;
        match listening.relay().await {}
    })
}
