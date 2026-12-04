//! From the accepted socket to an authenticated client: encryption, the
//! startup message, then who the client certificate says is connecting.

use std::net::SocketAddr;
use std::time::SystemTime;

use pgate_ca::CaError;
use r2e::rt::TcpStream;
use r2e::rt::io::{AsyncWrite, AsyncWriteExt};
use tokio_rustls::server::TlsStream;

use super::refusal::{LOGIN_HINT, audit_refusal, auth_refusal, lock_refusal, refuse};
use super::{ClientSession, SessionContext, SessionSlot};
use crate::pg::protocol::{
    self, CancelKey, ErrorResponse, FirstMessage, ProtocolError, Startup, sqlstate,
};
use crate::pg::tls::ALPN_POSTGRESQL;

/// First byte of a TLS record carrying a handshake message.
const TLS_HANDSHAKE: u8 = 0x16;

pub(super) enum Handshake {
    Session(Box<TlsStream<TcpStream>>, Box<ClientSession>, SessionSlot),
    Cancel(CancelKey),
    /// Refused (the client has been told) or gone.
    Closed,
}

/// How the client asked for TLS.
enum Negotiation {
    /// PostgreSQL 17 `sslnegotiation=direct`: the handshake comes first.
    Direct,
    /// `SSLRequest`, answered `S`.
    Requested,
}

pub(super) async fn handshake(
    ctx: &SessionContext,
    mut stream: TcpStream,
    peer: SocketAddr,
) -> Handshake {
    let negotiation = match negotiate(&mut stream, peer).await {
        Ok(negotiation) => negotiation,
        Err(ended) => return ended,
    };

    let mut stream = match ctx.tls.acceptor().accept(stream).await {
        Ok(stream) => Box::new(stream),
        Err(error) => {
            tracing::debug!(%peer, %error, "TLS handshake failed on the PostgreSQL port");
            return Handshake::Closed;
        }
    };
    let key_exchange = stream.get_ref().1.negotiated_key_exchange_group();
    tracing::debug!(%peer, key_exchange = ?key_exchange.map(|group| group.name()), "TLS on the PostgreSQL port");
    // Without the ALPN check a direct-TLS port answers any TLS client, which
    // is what cross-protocol attacks need.
    if matches!(negotiation, Negotiation::Direct)
        && stream.get_ref().1.alpn_protocol() != Some(ALPN_POSTGRESQL)
    {
        tracing::debug!(%peer, "direct TLS without the postgresql ALPN protocol");
        let _ = stream.shutdown().await;
        return Handshake::Closed;
    }

    let startup = match protocol::read_first_message(&mut stream).await {
        Ok(FirstMessage::Startup(startup)) => startup,
        Ok(FirstMessage::Cancel(key)) => return Handshake::Cancel(key),
        Ok(FirstMessage::SslRequest | FirstMessage::GssEncRequest) => {
            return protocol_violation(&mut *stream, peer, "encryption request inside TLS").await;
        }
        Err(error) => return protocol_error(&mut *stream, peer, error).await,
    };

    let certificate = stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|chain| chain.first())
        .map(|cert| ctx.ca.trust().verify(cert.as_ref(), SystemTime::now()));
    let verified = match certificate {
        Some(Ok(verified)) => verified,
        rejected => {
            let error = rejected.and_then(Result::err);
            let (reason, refusal) = certificate_refusal(error.as_ref());
            audit_refusal(peer, reason, None, Some(&startup));
            refuse(&mut *stream, &refusal).await;
            return Handshake::Closed;
        }
    };

    if let Some((reason, refusal)) = lock_refusal(&ctx.locks, &verified.identity) {
        audit_refusal(peer, reason, Some(&verified.identity), Some(&startup));
        refuse(&mut *stream, &refusal).await;
        return Handshake::Closed;
    }

    let Some(slot) = ctx.sessions.try_acquire() else {
        audit_refusal(
            peer,
            "too_many_sessions",
            Some(&verified.identity),
            Some(&startup),
        );
        let refusal = ErrorResponse::fatal(
            sqlstate::TOO_MANY_CONNECTIONS,
            "pgate has reached its session limit, try again later",
        );
        refuse(&mut *stream, &refusal).await;
        return Handshake::Closed;
    };

    tracing::info!(
        target: "pgate::audit",
        event = "pg_authenticated",
        %peer,
        sub = %verified.identity.sub,
        username = %verified.identity.username,
        serial = %verified.serial,
        database = %startup.database,
        role = %startup.user,
        "pg client authenticated"
    );
    let session = ClientSession {
        identity: verified.identity,
        cert_serial: verified.serial,
        cert_not_after: verified.not_after,
        cert_issued_at: verified.issued_at,
        startup,
        peer,
    };
    Handshake::Session(stream, Box::new(session), slot)
}

/// Reads what comes in clear, up to the point where TLS starts. `Err` is a
/// connection that ends here: a cancel request, a refusal, a client gone.
async fn negotiate(stream: &mut TcpStream, peer: SocketAddr) -> Result<Negotiation, Handshake> {
    let mut gss_refused = false;
    loop {
        let mut first = [0u8; 1];
        match stream.peek(&mut first).await {
            Ok(1) => {}
            _ => return Err(Handshake::Closed),
        }
        if first[0] == TLS_HANDSHAKE {
            return Ok(Negotiation::Direct);
        }
        match protocol::read_first_message(stream).await {
            Ok(FirstMessage::SslRequest) => {
                if stream.write_all(b"S").await.is_err() {
                    return Err(Handshake::Closed);
                }
                return Ok(Negotiation::Requested);
            }
            Ok(FirstMessage::GssEncRequest) if !gss_refused => {
                gss_refused = true;
                if stream.write_all(b"N").await.is_err() {
                    return Err(Handshake::Closed);
                }
            }
            Ok(FirstMessage::GssEncRequest) => {
                return Err(protocol_violation(stream, peer, "repeated GSSENCRequest").await);
            }
            // libpq sends cancel requests on a fresh connection, in clear
            // before PostgreSQL 17. The secret key is what protects them.
            Ok(FirstMessage::Cancel(key)) => return Err(Handshake::Cancel(key)),
            Ok(FirstMessage::Startup(startup)) => {
                refuse_plaintext(stream, peer, &startup).await;
                return Err(Handshake::Closed);
            }
            Err(error) => return Err(protocol_error(stream, peer, error).await),
        }
    }
}

async fn refuse_plaintext(stream: &mut TcpStream, peer: SocketAddr, startup: &Startup) {
    audit_refusal(peer, "no_tls", None, Some(startup));
    let refusal = ErrorResponse::fatal(
        sqlstate::INVALID_AUTHORIZATION,
        "pgate only accepts TLS connections with a client certificate",
    )
    .hint(
        "Connect with `pgate db connect`, or with sslmode=verify-full and the certificate \
         from `pgate login`.",
    );
    refuse(stream, &refusal).await;
}

/// The audit reason and the answer for a client certificate that is missing
/// (`None`) or that the user CA does not vouch for.
fn certificate_refusal(error: Option<&CaError>) -> (&'static str, ErrorResponse) {
    match error {
        None => (
            "no_certificate",
            auth_refusal("a client certificate is required").hint(LOGIN_HINT),
        ),
        Some(CaError::Expired) => (
            "certificate_expired",
            auth_refusal("your pgate certificate has expired").hint(LOGIN_HINT),
        ),
        Some(CaError::NotYetValid) => (
            "certificate_not_yet_valid",
            auth_refusal("your pgate certificate is not valid yet")
                .hint("Check the clock of this machine."),
        ),
        Some(CaError::UntrustedIssuer) => (
            "certificate_untrusted",
            auth_refusal("the client certificate was not issued by this pgate").hint(LOGIN_HINT),
        ),
        Some(_) => (
            "certificate_invalid",
            auth_refusal("the client certificate is not a valid pgate certificate")
                .hint(LOGIN_HINT),
        ),
    }
}

async fn protocol_error<S>(stream: &mut S, peer: SocketAddr, error: ProtocolError) -> Handshake
where
    S: AsyncWrite + Unpin,
{
    match error {
        // The client went away mid-message: nobody to answer.
        ProtocolError::Io(_) => Handshake::Closed,
        ProtocolError::Malformed(what) => protocol_violation(stream, peer, what).await,
        ProtocolError::UnsupportedProtocol(version) => {
            tracing::debug!(%peer, version, "unsupported frontend protocol");
            let refusal = ErrorResponse::fatal(
                sqlstate::FEATURE_NOT_SUPPORTED,
                format!(
                    "unsupported frontend protocol {}.{}: pgate speaks protocol 3",
                    version >> 16,
                    version & 0xffff
                ),
            );
            refuse(stream, &refusal).await;
            Handshake::Closed
        }
    }
}

async fn protocol_violation<S>(stream: &mut S, peer: SocketAddr, what: &'static str) -> Handshake
where
    S: AsyncWrite + Unpin,
{
    tracing::debug!(%peer, what, "malformed pg startup");
    refuse(
        stream,
        &ErrorResponse::fatal(sqlstate::PROTOCOL_VIOLATION, what),
    )
    .await;
    Handshake::Closed
}
