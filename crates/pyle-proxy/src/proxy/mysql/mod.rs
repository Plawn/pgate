//! Protocol 4.1 on both legs. The two handshakes have independent salts and sequence numbers.
mod audit;
mod upstream;
use super::access::Access;
use super::*;
use crate::pg::upstream::{Io, UpstreamAuth};
use db_protocol::mysql::*;
use pyle_common::Engine;
use std::io;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

pub async fn greet(stream: &mut TcpStream) -> io::Result<()> {
    let mut salt = [0; 20];
    getrandom::fill(&mut salt).map_err(|_| invalid())?;
    for b in &mut salt {
        *b = (*b % 94) + 33
    }
    send(stream, 0, &greeting(&salt, true)).await?;
    let request = read(stream, 1).await?;
    if request.len() != 32 || flags(&request)? & SSL == 0 {
        send(stream, 2, &refusal("TLS with client certificate required")).await?;
        return Err(invalid());
    }
    Ok(())
}

pub async fn serve(peer: Arc<Peer>, mut client: TlsStream<TcpStream>) {
    let Ok(Ok(msg)) = timeout(peer.context.handshake_timeout, read(&mut client, 2)).await else {
        return;
    };
    let Ok(login) = login(&msg, true) else { return };
    let (user, database) = if login.db.is_empty() {
        login.user.rsplit_once('@').unwrap_or(("", login.user))
    } else {
        (login.user, login.db)
    };
    let engine = match peer.context.targets.get(database).map(|t|t.engine) {
        Some(Engine::Mysql) => Engine::Mysql,
        _ => Engine::Doris,
    };
    let mut access = match peer
        .authorize(engine, database, user, login.app.map(str::to_owned))
        .await
    {
        Ok(a) => a,
        Err(e) => {
            let _ = send(&mut client, 3, &refusal(e)).await;
            return;
        }
    };
    let target = access.target.clone();
    let mut server = match timeout(target.connect_timeout(), connect(&access, login.charset)).await
    {
        Ok(Ok(server)) => server,
        _ => {
            let _ = send(&mut client, 3, &refusal("pyle could not open the target")).await;
            access.end("upstream_failed").await;
            return;
        }
    };
    let recording = &peer.context.recordings;
    let recorder = target
        .recorded()
        .then(|| recording.start(access.start.clone()))
        .flatten();
    let max = if target.recorded() {
        recording.max_statement()
    } else {
        0
    };
    let mut audit = audit::Audit::new(&access.start, target.query_log(), max, recorder.as_ref());
    let reason = tokio::select! {
       biased;
       reason=access.stop()=>reason,
       result=relay(&mut client,&mut server,&mut audit)=>if result.is_ok(){"closed"}else{"connection_lost"}
    };
    audit.finish();
    drop(audit);
    drop(client);
    drop(server);
    access.end(reason).await;
    if let Some(r) = recorder {
        r.finish(reason).await
    }
}

async fn connect(a: &Access, charset: u8) -> io::Result<Box<dyn Io>> {
    let t = &a.target;
    let mut tcp = TcpStream::connect(t.endpoint()).await?;
    let greeting = read(&mut tcp,0).await?;
    if t.engine == Engine::Mysql {
        return upstream::connect(a,charset,tcp,&greeting).await;
    }
    let (caps, salt) = server(&greeting)?;
    if caps & DATABASE == 0 {
        return Err(invalid());
    }
    let mut f = caps & FLAGS;
    let mut seq = 1;
    if t.secure() {
        if caps & SSL == 0 {
            return Err(invalid());
        }
        f |= SSL;
        send(&mut tcp, seq, &preamble(f, charset)).await?;
        seq += 1;
    }
    let mut db = t.upgrade(tcp, None).await.map_err(|_| invalid())?;
    let UpstreamAuth::Password(pass) = &a.auth else {
        return Err(invalid());
    };
    let pass = pass.current().map_err(|_| invalid())?;
    let msg = response(
        f,
        charset,
        &a.role,
        &t.dbname,
        &scramble(secrecy::ExposeSecret::expose_secret(&pass), &salt),
        "pyled",
    );
    send(&mut db, seq, &msg).await?;
    let mut reply = read(&mut db, seq + 1).await?;
    if let Some(challenge) = reply.strip_prefix(b"\xfemysql_native_password\0") {
        let salt = challenge.get(..20).ok_or_else(invalid)?;
        send(
            &mut db,
            seq + 2,
            &scramble(secrecy::ExposeSecret::expose_secret(&pass), salt),
        )
        .await?;
        reply = read(&mut db, seq + 3).await?;
    }
    if reply.first() != Some(&0) {
        return Err(invalid());
    }
    Ok(db)
}

// Inspect command bytes even with recording off. Never let a client
// renegotiate its login, multiplex statements, or enable local infile.
async fn relay(
    client: &mut TlsStream<TcpStream>,
    server: &mut Box<dyn Io>,
    audit: &mut audit::Audit<'_>,
) -> io::Result<()> {
    send(client, 3, &[0, 0, 0, 2, 0, 0, 0]).await?;
    let (mut cr, mut cw) = tokio::io::split(client);
    let (mut sr, mut sw) = tokio::io::split(server);
    let state = std::sync::Mutex::new(audit);
    let upload = async {
        let mut continuation = false;
        loop {
            let h = cr.read_u32_le().await?;
            let mut len = (h & 0xffffff) as usize;
            let more = len == 0xffffff;
            if !continuation {
                if h >> 24 != 0 || len == 0 {
                    return Err(invalid());
                }
                let op = cr.read_u8().await?;
                if !matches!(op, 1 | 2 | 3 | 4 | 14 | 22 | 23 | 24 | 25 | 26 | 28 | 31) {
                    return Err(invalid());
                }
                state.lock().map_err(|_| invalid())?.begin(op);
                sw.write_u32_le(h).await?;
                sw.write_u8(op).await?;
                len -= 1;
            } else {
                sw.write_u32_le(h).await?
            }
            let mut buf = [0; 16384];
            while len > 0 {
                let n = cr.read(&mut buf[..len.min(16384)]).await?;
                if n == 0 {
                    return Err(invalid());
                }
                state.lock().map_err(|_| invalid())?.input(&buf[..n]);
                sw.write_all(&buf[..n]).await?;
                len -= n;
            }
            sw.flush().await?;
            continuation = more;
        }
    };
    let download = async {
        let mut buf = [0; 16384];
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            state.lock().map_err(|_| invalid())?.answer(&buf[..n]);
            cw.write_all(&buf[..n]).await?;
            cw.flush().await?;
        }
    };
    tokio::select! {r=upload=>r,r=download=>r}
}
