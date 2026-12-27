//! The pipe a session becomes once the target answered `ReadyForQuery`.

use std::sync::atomic::{AtomicU64, Ordering};

use r2e::rt;
use r2e::rt::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// What a relay passed on. Kept by the caller: it is known however the
/// session ends, the relay being dropped where it stands.
#[derive(Default)]
pub(crate) struct Traffic {
    from_client: AtomicU64,
    to_client: AtomicU64,
}

impl Traffic {
    /// Bytes passed from the client to the target.
    pub(crate) fn sent(&self) -> u64 {
        self.from_client.load(Ordering::Relaxed)
    }

    /// Bytes passed from the target to the client.
    pub(crate) fn received(&self) -> u64 {
        self.to_client.load(Ordering::Relaxed)
    }
}

/// Passes bytes both ways until either side closes or fails, counting them in
/// `traffic`. A PostgreSQL connection has no use for a half-open state: when
/// one side is gone the session is over, and waiting for the other to notice
/// would keep its slot for nothing.
///
/// `seen` is shown what the client sent, once it is on its way to the target;
/// `answered`, what the target sent, once on its way to the client.
pub(crate) async fn relay<C, S>(
    client: &mut C,
    server: &mut S,
    traffic: &Traffic,
    journal: &mut Option<pyle_audit::Journal>,
    guard: Option<&crate::pg::operation::Guard<'_>>,
    mut seen: impl FnMut(&[u8]),
    answered: impl FnMut(&[u8]),
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut from_client, mut to_client) = tokio::io::split(client);
    let (mut from_server, mut to_server) = tokio::io::split(server);
    let upstream = async {
        if journal.is_some() || guard.is_some() {
            crate::pg::strict::forward(&mut from_client, &mut to_server, journal, guard, |bytes| {
                traffic
                    .from_client
                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                seen(bytes);
            })
            .await
        } else {
            pump(&mut from_client, &mut to_server, &traffic.from_client, seen).await
        }
    };
    rt::select! {
        ended = upstream => ended,
        ended = pump(&mut from_server, &mut to_client, &traffic.to_client, answered) => ended,
    }
}

/// One direction of [`relay`], until the reader reports its end.
async fn pump<R, W>(
    reader: &mut R,
    writer: &mut W,
    count: &AtomicU64,
    mut seen: impl FnMut(&[u8]),
) -> std::io::Result<()>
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
        seen(&buffer[..read]);
    }
}
