//! One access lease per HTTP request, including the response body.
mod route;
use super::access::log;
use super::*;
use crate::{
    pg::upstream::{Target, UpstreamAuth},
    recording::now_ms,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, channel::Channel, combinators::UnsyncBoxBody};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo},
    server::conn::auto::Builder,
};
use pyle_common::{
    Engine,
    recording::{RecordedStatement, StatementKind, StatementOutcome},
};
use std::{convert::Infallible, io, sync::Mutex};
use tokio::time::timeout;

type Body = UnsyncBoxBody<Bytes, io::Error>;
type Reply = Response<Body>;
fn error(status: u16, text: &'static str) -> Reply {
    let mut response = Response::new(
        Full::new(Bytes::from_static(text.as_bytes()))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = http::StatusCode::from_u16(status).expect("fixed status");
    response
}
pub async fn serve(peer: Arc<Peer>, stream: TlsStream<TcpStream>) {
    let stop = peer.shutdown.clone();
    let validity = peer
        .certificate
        .not_after
        .duration_since(std::time::SystemTime::now())
        .unwrap_or_default();
    let service = service_fn(move |req| {
        let peer = peer.clone();
        async move { Ok::<_, Infallible>(handle(peer, req).await.unwrap_or_else(|r| r)) }
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(std::time::Duration::from_secs(30));
    let conn = builder.serve_connection(TokioIo::new(stream), service);
    tokio::pin!(conn);
    tokio::select! {
        _ = &mut conn => {},
        _ = tokio::time::sleep(validity) => {
            conn.as_mut().graceful_shutdown();
            let _ = tokio::time::timeout(std::time::Duration::from_secs(5), conn).await;
        },
        _ = stop.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        },
    }
}

async fn handle(peer: Arc<Peer>, mut req: Request<Incoming>) -> Result<Reply, Reply> {
    let mut route =
        route::parse(&mut req).ok_or_else(|| error(400, "invalid ClickHouse request"))?;
    let app = req
        .headers()
        .get("user-agent")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let mut a = peer
        .authorize(Engine::Clickhouse, &route.db, &route.user, app)
        .await
        .map_err(|e| error(403, e))?;
    let target = a.target.clone();
    if (target.recorded() || target.query_log().is_some())
        && (req.headers().contains_key("content-encoding") || route.decompress)
    {
        a.end("refused").await;
        return Err(error(
            400,
            "compressed request bodies are not allowed on audited databases",
        ));
    }
    let archive = &peer.context.recordings;
    let max = if target.recorded() {
        archive.max_statement()
    } else {
        0
    };
    let limit = target.query_log().unwrap_or_default().max(max);
    let rec = target
        .recorded()
        .then(|| archive.start(a.start.clone()))
        .flatten();
    let prefix = Arc::new(Mutex::new(Vec::new()));
    let at = now_ms();
    let id = a.open.id().to_string();
    let auth = a.auth.clone();
    let role = a.role.clone();
    if let Some(session) = route.session {
        use sha2::{Digest, Sha256};
        // An HTTP session holds settings, temporary tables and database state.
        let mut hash = Sha256::new();
        for field in [
            peer.certificate.serial.as_str(),
            a.start.sub.as_str(),
            &route.db,
            role.as_str(),
            &session,
        ] {
            hash.update((field.len() as u64).to_be_bytes());
            hash.update(field.as_bytes());
        }
        let value = hash
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        route.query.push(("session_id".into(), value));
    }
    let mut cancel = CancelQuery(Some((
        target.clone(),
        auth.clone(),
        role.clone(),
        id.clone(),
    )));
    let remote = forward(
        req,
        &target,
        &auth,
        &role,
        route.query,
        &id,
        (prefix.clone(), limit),
    );
    let mut stopped_reason: Option<&'static str> = None;
    let answer = tokio::select! {
       biased;
       reason = a.stop() => {
           stopped_reason = Some(reason);
           Err(error(403, "session closed"))
       }
       result = remote => result.map_err(|_| error(502, "ClickHouse unavailable"))
    };
    let body_prefix = prefix.lock().map(|b| b.clone()).unwrap_or_default();
    let sql = match route.sql {
        Some(q) if body_prefix.is_empty() => q.into_bytes(),
        Some(q) => {
            let mut combined = q.into_bytes();
            combined.push(b'\n');
            combined.extend_from_slice(&body_prefix);
            combined
        }
        None => body_prefix,
    };
    let (statement, truncated) = route::sql(&sql, limit);
    let mut item = RecordedStatement {
        seq: 1,
        at_ms: at,
        duration_ms: 0,
        kind: StatementKind::Query,
        statement,
        truncated,
        outcome: StatementOutcome::Unfinished,
    };
    if let Some(cap) = target.query_log() {
        log(&a.start, &item, cap)
    }
    if item.statement.len() > max {
        item.statement
            .truncate(item.statement.floor_char_boundary(max));
        item.truncated = true
    }
    let answer = match answer {
        Ok(ans) if !matches!(ans.status().as_u16(), 401 | 403) => ans,
        other => {
            let reason = stopped_reason.unwrap_or("upstream_failed");
            a.end(reason).await;
            if let Some(rec) = rec {
                rec.record(item);
                rec.finish(reason).await
            }
            return Err(other
                .err()
                .unwrap_or_else(|| error(502, "ClickHouse login refused")));
        }
    };
    let (mut parts, mut incoming) = answer.into_parts();
    parts.headers.remove("connection");
    parts.headers.remove("transfer-encoding");
    let mut failed =
        !parts.status.is_success() || parts.headers.contains_key("x-clickhouse-exception-code");
    let code = parts
        .headers
        .get("x-clickhouse-exception-code")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(parts.status.as_str())
        .to_string();
    let rows = parts
        .headers
        .get("x-clickhouse-summary")
        .and_then(|v| serde_json::from_slice::<serde_json::Value>(v.as_bytes()).ok())
        .and_then(|s| {
            ["written_rows", "result_rows"]
                .iter()
                .filter_map(|k| s.get(k)?.as_str()?.parse::<u64>().ok())
                .max()
        });
    let (mut tx, body) = Channel::<Bytes, io::Error>::new(2);
    let opaque = parts.headers.contains_key("content-encoding");
    tokio::spawn(async move {
        let mut tail = Vec::<u8>::new();
        let stream = async {
            while let Some(frame) = incoming.frame().await {
                let Ok(frame) = frame else {
                    return "connection_lost";
                };
                if let Some(data) = frame.data_ref() {
                    let start = data.len().saturating_sub(16384);
                    tail.extend(&data[start..]);
                    if tail.len() > 16384 {
                        tail.drain(..tail.len() - 16384);
                    }
                }
                if tx.send(frame).await.is_err() {
                    return "client_closed";
                }
            }
            "closed"
        };
        let reason = tokio::select! {
            biased;
            reason = a.stop() => reason,
            reason = stream => reason,
        };
        if reason != "closed" {
            tx.abort(io::Error::other("pyle session closed"))
        } else {
            cancel.0.take();
            drop(tx);
            failed |= tail.windows(13).any(|s| s == b"__exception__");
            item.outcome = if failed {
                StatementOutcome::Error {
                    code,
                    message: "ClickHouse query failed".into(),
                }
            } else if opaque {
                StatementOutcome::Unfinished
            } else {
                StatementOutcome::Ok { rows, tag: None }
            };
        }
        item.duration_ms = now_ms().saturating_sub(at);
        a.end(reason).await;
        if let Some(rec) = rec {
            rec.record(item);
            rec.finish(reason).await
        }
    });
    Ok(Response::from_parts(parts, body.boxed_unsync()))
}

// Dropping the request before headers, revoking the session, or abandoning
// its streamed body all cancel the exact query generated by this gateway.
struct CancelQuery(Option<(Arc<Target>, UpstreamAuth, pyle_common::RoleName, String)>);
impl Drop for CancelQuery {
    fn drop(&mut self) {
        let Some((target, auth, role, id)) = self.0.take() else {
            return;
        };
        if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return;
        }
        tokio::spawn(async move {
            let sql = format!("KILL QUERY WHERE query_id = '{id}' ASYNC");
            let req = Request::post("/")
                .body(Full::new(Bytes::from(sql)))
                .expect("static URL");
            let request = forward(
                req,
                &target,
                &auth,
                &role,
                vec![],
                "",
                (Default::default(), 0),
            );
            let _ = timeout(std::time::Duration::from_secs(2), request).await;
        });
    }
}
async fn forward<B>(
    req: Request<B>,
    target: &Target,
    auth: &UpstreamAuth,
    role: &pyle_common::RoleName,
    mut query: Vec<(String, String)>,
    id: &str,
    (prefix, limit): (Arc<Mutex<Vec<u8>>>, usize),
) -> Result<Response<Incoming>, ()>
where
    B: hyper::body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    let cert = match auth {
        UpstreamAuth::Certificate(ca) => Some((role, ca.as_ref())),
        _ => None,
    };
    let mut sender = timeout(target.connect_timeout(), async {
        let tcp = TcpStream::connect(target.endpoint())
            .await
            .map_err(|_| ())?;
        let upstream = target.upgrade(tcp, cert).await.map_err(|_| ())?;
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(upstream))
            .await
            .map_err(|_| ())?;
        tokio::spawn(async move {
            let _ = connection.await;
        });
        Ok::<_, ()>(sender)
    })
    .await
    .map_err(|_| ())??;
    query.push(("database".into(), target.dbname.clone()));
    if !id.is_empty() {
        query.push(("query_id".into(), id.to_owned()));
    }
    let q = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(query)
        .finish();
    let (host, port) = target.endpoint();
    let mut out = Request::builder()
        .method(req.method())
        .uri(format!("{}?{q}", req.uri().path()))
        .header("host", format!("{host}:{port}"))
        .header("x-clickhouse-user", role.as_str());
    out = match auth {
        UpstreamAuth::Password(p) => {
            let secret = p.current().map_err(|_| ())?;
            out.header("x-clickhouse-key", secrecy::ExposeSecret::expose_secret(&secret))
        }
        UpstreamAuth::Certificate(_) => out.header("x-clickhouse-ssl-certificate-auth", "on"),
        _ => return Err(()),
    };
    for name in [
        "accept-encoding",
        "content-type",
        "content-encoding",
        "user-agent",
        "x-clickhouse-format",
    ] {
        if let Some(value) = req.headers().get(name) {
            out = out.header(name, value)
        }
    }
    let capture = !req.headers().contains_key("content-encoding");
    let body = req.into_body().map_frame(move |f| {
        if capture
            && let Some(data) = f.data_ref()
            && let Ok(mut buf) = prefix.lock()
        {
            let n = data
                .len()
                .min((limit.saturating_add(1)).saturating_sub(buf.len()));
            buf.extend(&data[..n])
        }
        f
    });
    sender
        .send_request(out.body(body).map_err(|_| ())?)
        .await
        .map_err(|_| ())
}
