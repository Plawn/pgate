//! A loopback port where nothing listens, and that no other test can take.

use std::net::{SocketAddr, TcpListener, TcpStream};

/// A port merely freed could be taken by a test running beside. This one is
/// held by a connection made to it before its listener was closed: a new
/// connection there is refused, and binding it fails, while both ends live.
pub struct ClosedPort {
    _held: (TcpStream, TcpStream),
    pub addr: SocketAddr,
}

impl ClosedPort {
    pub fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        drop(listener);
        Self {
            _held: (client, server),
            addr,
        }
    }
}
