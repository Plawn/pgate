//! Optional private PostgreSQL route. One listener authenticates one worker
//! certificate for one target. No destination or credentials cross this API.
//! The existing PostgreSQL TLS layer remains end-to-end.
use crate::pg::kx;
use pyle_common::DatabaseName;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject};
use rustls::{ClientConfig, RootCertStore, ServerConfig, server::WebPkiClientVerifier};
use serde::Deserialize;
use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{Mutex, mpsc, oneshot},
    task::{JoinHandle, JoinSet},
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector, server::TlsStream};

const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(30);
const ALPN: &[u8] = b"pyle-postgres-worker/1";

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub listen: SocketAddr,
    pub tls: Files,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Files {
    certificate: PathBuf,
    private_key: PathBuf,
    peer_ca: PathBuf,
    peer_certificate: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    gateway: SocketAddr,
    gateway_name: String,
    postgres: SocketAddr,
    tls: Files,
}

struct Keys {
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    roots: RootCertStore,
    peer: CertificateDer<'static>,
}

fn read_certs(path: &Path) -> io::Result<Vec<CertificateDer<'static>>> {
    CertificateDer::pem_file_iter(path)
        .map_err(io::Error::other)?
        .collect::<Result<_, _>>()
        .map_err(io::Error::other)
}

impl Files {
    fn load(&self) -> io::Result<Keys> {
        let mut roots = RootCertStore::empty();
        for ca in read_certs(&self.peer_ca)? {
            roots.add(ca).map_err(io::Error::other)?;
        }
        let peer =
            CertificateDer::from_pem_file(&self.peer_certificate).map_err(io::Error::other)?;
        Ok(Keys {
            certs: read_certs(&self.certificate)?,
            key: PrivateKeyDer::from_pem_file(&self.private_key).map_err(io::Error::other)?,
            roots,
            peer,
        })
    }
}

type Link = TlsStream<TcpStream>;
type Requests = Arc<Mutex<mpsc::Receiver<oneshot::Sender<Link>>>>;

pub(super) struct Gateway {
    pub(super) address: SocketAddr,
    requests: mpsc::Sender<oneshot::Sender<Link>>,
    listener: JoinHandle<()>,
}
impl Drop for Gateway {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

impl Gateway {
    pub(super) fn bind(route: &Route, database: &DatabaseName) -> io::Result<Self> {
        let keys = route.tls.load()?;
        let provider = kx::provider(Default::default());
        let clients =
            WebPkiClientVerifier::builder_with_provider(Arc::new(keys.roots), provider.clone())
                .build()
                .map_err(io::Error::other)?;
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_client_cert_verifier(clients)
            .with_single_cert(keys.certs, keys.key)
            .map_err(io::Error::other)?;
        config.alpn_protocols = vec![ALPN.to_vec()];
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let handle = tokio::runtime::Handle::try_current().map_err(io::Error::other)?;
        let socket = std::net::TcpListener::bind(route.listen)?;
        socket.set_nonblocking(true)?;
        let incoming = TcpListener::from_std(socket)?;
        let (requests, rx) = mpsc::channel(16);
        let address = incoming.local_addr()?;
        let pending: Requests = Arc::new(Mutex::new(rx));
        let name = database.clone();
        let listener = handle.spawn(async move {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    _ = tasks.join_next(), if !tasks.is_empty() => {},
                    result = incoming.accept(), if tasks.len() < 16 => {
                        let Ok((tcp, addr)) = result else {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            continue;
                        };
                        tasks.spawn(offer(tcp, addr, acceptor.clone(), keys.peer.clone(),
                            pending.clone(), name.clone()));
                    }
                }
            }
        });
        Ok(Self {
            address,
            requests,
            listener,
        })
    }

    pub(super) async fn open(&self) -> io::Result<Link> {
        let (send, recv) = oneshot::channel();
        self.requests
            .send(send)
            .await
            .map_err(|_| io::Error::other("worker listener stopped"))?;
        recv.await
            .map_err(|_| io::Error::other("worker unavailable"))
    }
}

async fn offer(
    tcp: TcpStream,
    addr: SocketAddr,
    acceptor: TlsAcceptor,
    peer: CertificateDer<'static>,
    queue: Requests,
    database: DatabaseName,
) {
    let Ok(Ok(mut link)) = timeout(HANDSHAKE, acceptor.accept(tcp)).await else {
        return;
    };
    let tls = link.get_ref().1;
    if tls.alpn_protocol() != Some(ALPN)
        || tls.peer_certificates().and_then(|v| v.first()) != Some(&peer)
    {
        tracing::warn!(target:"pyle::audit", event="worker_refused", %database, %addr, "wrong PostgreSQL worker");
        return;
    }
    // A disconnected or expired worker cannot consume a waiting client's slot.
    // Skip requests cancelled during an outage without losing the live worker.
    let claim = async {
        let mut pending = queue.lock().await;
        while let Some(reply) = pending.recv().await {
            if !reply.is_closed() {
                return Some(reply);
            }
        }
        None
    };
    tokio::select! {
        _ = link.read_u8() => {},
        _ = tokio::time::sleep(IDLE) => {},
        Some(reply) = claim => {
            if reply.send(link).is_ok() {
                tracing::info!(target:"pyle::audit", event="worker_selected", %database, %addr, "private PostgreSQL route");
            }
        }
    }
}

struct Worker {
    config: Settings,
    name: ServerName<'static>,
    connector: TlsConnector,
    peer: CertificateDer<'static>,
}

impl Worker {
    fn new(config: Settings) -> io::Result<Self> {
        let keys = config.tls.load()?;
        let name = ServerName::try_from(config.gateway_name.clone()).map_err(io::Error::other)?;
        let mut tls = ClientConfig::builder_with_provider(kx::provider(Default::default()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(io::Error::other)?
            .with_root_certificates(keys.roots)
            .with_client_auth_cert(keys.certs, keys.key)
            .map_err(io::Error::other)?;
        tls.alpn_protocols = vec![ALPN.to_vec()];
        Ok(Self {
            config,
            name,
            connector: TlsConnector::from(Arc::new(tls)),
            peer: keys.peer,
        })
    }

    async fn serve(&self) -> io::Result<()> {
        let mut link = timeout(HANDSHAKE, async {
            let tcp = TcpStream::connect(self.config.gateway).await?;
            self.connector.connect(self.name.clone(), tcp).await
        })
        .await??;
        let tls = link.get_ref().1;
        if tls.alpn_protocol() != Some(ALPN)
            || tls.peer_certificates().and_then(|v| v.first()) != Some(&self.peer)
        {
            return Err(io::Error::other("wrong gateway certificate or protocol"));
        }
        let mut request = [0; 8];
        timeout(IDLE + HANDSHAKE, link.read_exact(&mut request)).await??;
        if request != super::target::SSL_REQUEST {
            return Err(io::Error::other("expected PostgreSQL SSLRequest"));
        }
        let mut pg = timeout(HANDSHAKE, async {
            let mut pg = TcpStream::connect(self.config.postgres).await?;
            pg.write_all(&request).await?;
            if pg.read_u8().await? != b'S' {
                return Err(io::Error::other("PostgreSQL requires verified TLS"));
            }
            io::Result::Ok(pg)
        })
        .await??;
        link.write_all(b"S").await?;
        tokio::io::copy_bidirectional(&mut link, &mut pg).await?;
        Ok(())
    }
}

/// Four bounded slots. No database password, user CA or signing authority.
pub async fn run(path: &Path) -> io::Result<()> {
    let settings = serde_yaml::from_slice(&std::fs::read(path)?).map_err(io::Error::other)?;
    let worker = Arc::new(Worker::new(settings)?);
    let mut tasks = JoinSet::new();
    for _ in 0..4 {
        let worker = worker.clone();
        tasks.spawn(async move {
            loop {
                if let Err(error) = worker.serve().await {
                    if error.kind() != io::ErrorKind::UnexpectedEof {
                        tracing::warn!(%error,"PostgreSQL worker reconnecting");
                    }
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
        });
    }
    tasks.join_next().await;
    Err(io::Error::other("worker task stopped"))
}
