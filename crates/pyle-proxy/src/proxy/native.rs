//! Native is opt-in. Target construction refuses it when SQL inspection is required.
use super::*;
use crate::pg::upstream::UpstreamAuth;
use db_protocol::native::Hello;
use pyle_common::Engine;
use tokio::time::timeout;

pub async fn serve(peer: Arc<Peer>, mut client: TlsStream<TcpStream>) {
    let Ok(Ok(hello)) = timeout(peer.context.handshake_timeout, Hello::read(&mut client)).await
    else {
        return;
    };
    let Ok(mut a) = peer
        .authorize(
            Engine::Clickhouse,
            &hello.database,
            &hello.user,
            Some(hello.client.clone()),
        )
        .await
    else {
        return;
    };
    let connect = async {
        let port = a.target.native_port?;
        let tcp = TcpStream::connect((a.target.endpoint().0, port))
            .await
            .ok()?;
        let mut db = a.target.upgrade(tcp, None).await.ok()?;
        let UpstreamAuth::Password(password) = &a.auth else {
            return None;
        };
        let password = password.current().ok()?;
        hello
            .send(
                &mut db,
                &a.target.dbname,
                &a.role,
                secrecy::ExposeSecret::expose_secret(&password),
            )
            .await
            .ok()?;
        Some(db)
    };
    let Ok(Some(mut db)) = timeout(a.target.connect_timeout(), connect).await else {
        a.end("upstream_failed").await;
        return;
    };
    let reason = tokio::select! {
        biased;
        reason=a.stop()=>reason,
        result=tokio::io::copy_bidirectional(&mut client,&mut db)=>if result.is_ok(){"closed"}else{"connection_lost"}
    };
    drop(client);
    drop(db);
    a.end(reason).await;
}
