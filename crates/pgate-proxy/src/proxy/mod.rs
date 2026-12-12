//! Data plane shared by the wire adapters.
mod access;
mod clickhouse;
pub mod kx;
pub mod listener;
mod mysql;
mod native;
pub mod proxy_protocol;
pub(crate) mod relay;
pub mod tls;
use crate::pg::session::SessionContext;
use pgate_ca::VerifiedCertificate;
use pgate_common::Protocol;
use r2e::rt::{CancelToken, TcpStream};
use std::{net::SocketAddr, sync::Arc};
use tokio_rustls::server::TlsStream;

struct Peer {
    protocol: Protocol,
    context: Arc<SessionContext>,
    addr: SocketAddr,
    certificate: VerifiedCertificate,
    shutdown: CancelToken,
}
pub async fn serve(
    protocol: Protocol,
    ctx: Arc<SessionContext>,
    mut stream: TcpStream,
    mut addr: SocketAddr,
    shutdown: CancelToken,
) {
    let handshake = async {
        if ctx.proxy_protocol {
            addr = proxy_protocol::read_header(&mut stream)
                .await?
                .unwrap_or(addr)
        }
        if protocol == Protocol::Mysql {
            mysql::greet(&mut stream).await?
        }
        let stream = ctx.tls.acceptor().accept(stream).await?;
        let cert = stream
            .get_ref()
            .1
            .peer_certificates()
            .and_then(|c| c.first())
            .and_then(|c| {
                ctx.ca
                    .trust()
                    .verify(c.as_ref(), std::time::SystemTime::now())
                    .ok()
            })
            .ok_or_else(|| std::io::Error::other("client certificate refused"))?;
        Ok::<_, std::io::Error>((stream, cert))
    };
    let Ok(Ok((stream, certificate))) =
        tokio::time::timeout(ctx.handshake_timeout, handshake).await
    else {
        tracing::warn!(target:"pgate::audit",event="db_auth_failed",?protocol,%addr,"handshake refused");
        return;
    };
    let peer = Arc::new(Peer {
        protocol,
        context: ctx,
        certificate,
        addr,
        shutdown,
    });
    if protocol == Protocol::Mysql {
        mysql::serve(peer, stream).await
    } else if protocol == Protocol::ClickhouseNative {
        native::serve(peer, stream).await
    } else if protocol == Protocol::ClickhouseHttp {
        clickhouse::serve(peer, stream).await
    }
}
