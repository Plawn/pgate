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
    pub async fn open(tunnel: Tunnel, bind: SocketAddr) -> Result<Self> {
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

    /// The address clients connect to.
    pub fn local(&self) -> SocketAddr {
        self.local
    }

    /// Relays every client, until the process ends.
    pub async fn relay(self) -> Infallible {
        loop {
            let (stream, peer) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(error) => {
                    // Out of file descriptors, typically: let some close.
                    eprintln!("pgate: cannot accept a connection: {error}");
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    continue;
                }
            };
            let _ = stream.set_nodelay(true);
            let tunnel = self.tunnel.clone();
            tokio::spawn(async move {
                if let Err(refusal) = tunnel.serve(stream).await {
                    eprintln!("pgate: connection from {peer}: {}", refusal.message);
                }
            });
        }
    }
}

/// Listens on `bind` and relays until the process is interrupted.
/// `announce` is called once the port is open, with its address.
pub fn run(tunnel: Tunnel, bind: SocketAddr, announce: impl FnOnce(SocketAddr)) -> Result<()> {
    runtime()?.block_on(async {
        let listening = Listening::open(tunnel, bind).await?;
        announce(listening.local());
        match listening.relay().await {}
    })
}
