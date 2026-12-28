use super::*;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use db_protocol::mysql as my;
use http_body_util::{BodyExt, Full, combinators::UnsyncBoxBody};
use hyper::{Request, Response, body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use secrecy::{ExposeSecret, SecretString};
use std::io;
use zeroize::Zeroizing;

/// An embedded driver must hold this guard for the lifetime of its pool.
/// Never persist the port or the random loopback-only password.
pub struct Connection {
    address: std::net::SocketAddr,
    password: SecretString,
    guard: Guard,
}
enum Guard {
    Local(tokio::task::JoinHandle<std::convert::Infallible>),
    Agent { lease: Box<crate::broker::Stream> },
}
impl Connection {
    pub(crate) fn from_agent(
        port: u16,
        password: SecretString,
        lease: crate::broker::Stream,
    ) -> Self {
        Self {
            address: ([127, 0, 0, 1], port).into(),
            password,
            guard: Guard::Agent {
                lease: Box::new(lease),
            },
        }
    }
    /// Wait for the listener to stop, including expiry of a delegated lease.
    pub async fn closed(&mut self) {
        match &mut self.guard {
            Guard::Agent { lease } => {
                let _ = lease.read_u8().await;
            }
            Guard::Local(task) => {
                let _ = task.await;
            }
        }
    }
    pub fn endpoint(&self) -> std::net::SocketAddr {
        self.address
    }
    pub fn password(&self) -> &str {
        self.password.expose_secret()
    }
}
impl Drop for Connection {
    fn drop(&mut self) {
        if let Guard::Local(task) = &self.guard {
            task.abort()
        }
    }
}
pub(super) async fn postgres_auth<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    password: &str,
) -> io::Result<()> {
    s.write_all(b"R\0\0\0\x08\0\0\0\x03").await?;
    s.flush().await?;
    if s.read_u8().await? != b'p' || s.read_u32().await? as usize != password.len() + 5 {
        return Err(io::Error::other("password required"));
    }
    let mut value = Zeroizing::new(vec![0; password.len() + 1]);
    s.read_exact(&mut value).await?;
    if value.last() != Some(&0) || !crate::ct_eq(&value[..value.len() - 1], password.as_bytes()) {
        return Err(io::Error::other("invalid local password"));
    }
    Ok(())
}
type Body = UnsyncBoxBody<Bytes, hyper::Error>;
impl Tunnel {
    pub async fn open_private(self) -> crate::Result<Connection> {
        let listener = Listening::open(self, ([127, 0, 0, 1], 0).into()).await?;
        Ok(Connection {
            address: listener.local(),
            password: listener.password().into(),
            guard: Guard::Local(tokio::spawn(listener.relay())),
        })
    }
    async fn upgrade(&self, tcp: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        let config = self
            .client_config()
            .await
            .map_err(|e| io::Error::other(e.message))?;
        let name = ServerName::try_from(self.host.clone()).map_err(io::Error::other)?;
        TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
    }
    pub(super) async fn native<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut local: S,
    ) -> io::Result<()> {
        let mut db = timeout(STARTUP_TIMEOUT, async {
            let hello = db_protocol::native::Hello::read(&mut local).await?;
            if self.local_password.as_ref().is_some_and(|p| {
                !crate::ct_eq(p.expose_secret().as_bytes(), hello.password.as_bytes())
            }) {
                return Err(io::Error::other("invalid local password"));
            }
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            let mut db = self.upgrade(tcp).await?;
            hello.send(&mut db, &self.database, &self.user, "").await?;
            Ok(db)
        })
        .await
        .map_err(io::Error::other)??;
        tokio::io::copy_bidirectional(&mut local, &mut db).await?;
        Ok(())
    }
    pub(super) async fn mysql<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        mut local: S,
    ) -> io::Result<()> {
        let connected = async {
            let mut salt = [0; 20];
            getrandom::fill(&mut salt).map_err(|_| my::invalid())?;
            for b in &mut salt {
                *b = *b % 94 + 33
            }
            my::send(&mut local, 0, &my::greeting(&salt, false)).await?;
            let msg = my::read(&mut local, 1).await?;
            let login = my::login(&msg, false)?;
            if let Some(p) = &self.local_password
                && !crate::ct_eq(login.response, &my::scramble(p.expose_secret(), &salt))
            {
                return Err(my::invalid());
            }
            let mut tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            let (flags, _) = my::server(&my::read(&mut tcp, 0).await?)?;
            if flags & my::SSL == 0 {
                return Err(my::invalid());
            }
            let f = flags & (my::FLAGS | my::SSL);
            my::send(&mut tcp, 1, &my::preamble(f, login.charset)).await?;
            let mut db = self.upgrade(tcp).await?;
            my::send(
                &mut db,
                2,
                &my::response(
                    f,
                    login.charset,
                    &self.user,
                    &self.database,
                    &[],
                    &self.application.to_string(),
                ),
            )
            .await?;
            let reply = my::read(&mut db, 3).await?;
            my::send(&mut local, 2, &reply).await?;
            if reply[0] != 0 {
                return Err(my::invalid());
            }
            Ok(db)
        };
        let mut db = timeout(STARTUP_TIMEOUT, connected)
            .await
            .map_err(io::Error::other)??;
        tokio::io::copy_bidirectional(&mut local, &mut db).await?;
        Ok(())
    }
    pub(super) async fn http<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
        &self,
        local: S,
    ) -> Result<(), Refusal> {
        let service = service_fn(|req| async move {
            let response = self.forward(req).await.unwrap_or_else(|code| {
                let body = Full::new(Bytes::from_static(b"pyle connection refused"))
                    .map_err(|never| match never {})
                    .boxed_unsync();
                let mut r = Response::new(body);
                *r.status_mut() = code;
                r
            });
            Ok::<_, std::convert::Infallible>(response)
        });
        hyper::server::conn::http1::Builder::new()
            .serve_connection(TokioIo::new(local), service)
            .await
            .map_err(|_| Refusal::new(CONNECTION_FAILURE, "HTTP relay failed"))
    }
    async fn forward(&self, req: Request<Incoming>) -> Result<Response<Body>, hyper::StatusCode> {
        use hyper::StatusCode as Status;
        if let Some(pass) = &self.local_password {
            let provided = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.strip_prefix("Basic "))
                .and_then(|s| STANDARD.decode(s).ok().map(Zeroizing::new));
            let expected = Zeroizing::new(format!("{}:{}", self.user, pass.expose_secret()));
            let ok = provided
                .as_deref()
                .is_some_and(|got| crate::ct_eq(got, expected.as_bytes()));
            if !ok {
                return Err(Status::UNAUTHORIZED);
            }
        }
        let query = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(
                url::form_urlencoded::parse(req.uri().query().unwrap_or("").as_bytes())
                    .filter(|(k, _)| !matches!(k.as_ref(), "user" | "database" | "password")),
            )
            .finish();
        let path = match req.uri().path() {
            "/" => "/",
            "/ping" => "/ping",
            _ => return Err(Status::BAD_REQUEST),
        };
        let mut out = Request::builder()
            .method(req.method())
            .uri(format!("{path}?{query}"))
            .header("host", &self.host)
            .header("user-agent", self.application.to_string())
            .header("x-clickhouse-database", &self.database)
            .header("x-clickhouse-user", &self.user);
        for key in [
            "content-type",
            "content-encoding",
            "accept-encoding",
            "x-clickhouse-format",
        ] {
            if let Some(v) = req.headers().get(key) {
                out = out.header(key, v)
            }
        }
        let req = out.body(req.into_body()).map_err(|_| Status::BAD_REQUEST)?;
        let tls = timeout(CONNECT_TIMEOUT, async {
            let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
            self.upgrade(tcp).await
        })
        .await
        .map_err(|_| Status::GATEWAY_TIMEOUT)?
        .map_err(|_| Status::BAD_GATEWAY)?;
        let (mut client, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|_| Status::BAD_GATEWAY)?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .send_request(req)
            .await
            .map(|r| r.map(|b| b.boxed_unsync()))
            .map_err(|_| Status::BAD_GATEWAY)
    }
}
