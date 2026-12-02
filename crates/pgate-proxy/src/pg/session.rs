//! One client connection on the PostgreSQL port.

use std::net::SocketAddr;

use r2e::rt::{CancelToken, TcpStream};

/// Handles one accepted connection, until it ends or `shutdown` fires.
///
/// Empty for now: the connection is closed at once. TLS termination and the
/// identity land with #1582, the upstream relay with #1583.
pub async fn run(stream: TcpStream, peer: SocketAddr, _shutdown: CancelToken) {
    tracing::debug!(%peer, "pg connection accepted and closed (listener is a skeleton)");
    drop(stream);
}
