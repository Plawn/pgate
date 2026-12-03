//! The pipe a session becomes once the target answered `ReadyForQuery`.

use std::sync::atomic::{AtomicU64, Ordering};

use r2e::rt;
use r2e::rt::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Passes bytes both ways until either side closes or fails, and returns what
/// went from the client to the target and back. A PostgreSQL connection has
/// no use for a half-open state: when one side is gone the session is over,
/// and waiting for the other to notice would keep its slot for nothing.
pub(super) async fn relay<C, S>(client: &mut C, server: &mut S) -> std::io::Result<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_server, mut to_server) = tokio::io::split(server);
    let (sent, received) = (AtomicU64::new(0), AtomicU64::new(0));
    let ended = rt::select! {
        ended = pump(&mut from_client, &mut to_server, &sent) => ended,
        ended = pump(&mut from_server, &mut to_client, &received) => ended,
    };
    ended.map(|()| (sent.into_inner(), received.into_inner()))
}

/// One direction of [`relay`], until the reader reports its end.
async fn pump<R, W>(reader: &mut R, writer: &mut W, count: &AtomicU64) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        let read = reader.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        writer.write_all(&buffer[..read]).await?;
        writer.flush().await?;
        count.fetch_add(read as u64, Ordering::Relaxed);
    }
}
