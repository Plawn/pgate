#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::print_stdout, clippy::print_stderr)
)]
//! Loopback-only test fixtures. No production code depends on this crate.
use std::{io, net::SocketAddr};
use tokio::{
    net::{TcpListener, TcpStream},
    sync::{mpsc, oneshot},
    task::JoinSet,
};

/// A command is acknowledged after all existing connections have been dropped.
#[derive(Debug)]
pub struct Switch {
    pub address: SocketAddr,
    command: mpsc::Sender<(bool, oneshot::Sender<()>)>,
}

impl Switch {
    pub async fn start(target: SocketAddr) -> io::Result<Self> {
        if !target.ip().is_loopback() {
            return Err(io::Error::other("expected a local test fixture"));
        }
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let (command, mut rx) = mpsc::channel::<(bool, oneshot::Sender<()>)>(1);
        tokio::spawn(async move {
            let mut up = true;
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    message=rx.recv()=>{
                        let Some((state,done))=message else {return};
                        up=state;
                        if !up {connections.shutdown().await;}
                        let _=done.send(());
                    }
                    result=listener.accept()=>{
                        let Ok((mut client,_))=result else{return};
                        if up {
                            connections.spawn(async move{
                                if let Ok(mut server)=TcpStream::connect(target).await {
                                    let _=tokio::io::copy_bidirectional(&mut client,&mut server).await;
                                }
                            });
                        }
                    }
                    _=connections.join_next(),if !connections.is_empty()=>{}
                }
            }
        });
        Ok(Self { address, command })
    }

    pub async fn set_up(&self, state: bool) -> io::Result<()> {
        let (done, ack) = oneshot::channel();
        self.command
            .send((state, done))
            .await
            .map_err(|_| io::Error::other("fixture stopped"))?;
        ack.await.map_err(io::Error::other)
    }
}

/// Fresh trust domain per test process. The PEM key never goes to disk.
pub fn user_authority(name: &str, validity: std::time::Duration) -> pyle_ca::CertificateAuthority {
    use pyle_ca::CertificateAuthority;
    let generated = CertificateAuthority::generate(name, validity).expect("generate test CA");
    use secrecy::ExposeSecret;
    CertificateAuthority::from_pem(&generated.cert_pem, generated.key_pem.expose_secret())
        .expect("load test CA")
}

// These modules implement scripted test peers. Invalid test data and setup
// errors must fail their caller immediately, just as in an integration test.
#[allow(clippy::unwrap_used, reason = "scripted PostgreSQL test peer")]
pub mod fake_pg;
#[allow(clippy::unwrap_used, reason = "in-memory recording test bucket")]
pub mod fake_s3;
#[allow(
    clippy::unwrap_used,
    reason = "stub issuer and control plane for SDK tests"
)]
pub mod oidc;
#[allow(clippy::unwrap_used, reason = "disposable OpenSSH test container")]
pub mod openssh;
