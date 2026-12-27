//! The first packet of a client, and what is answered when it is refused.

use super::*;

/// Why a local connection got nowhere: said to the client as a PostgreSQL
/// error, and to the terminal of the tunnel.
#[derive(Debug)]
pub struct Refusal {
    pub(super) code: &'static str,
    pub message: String,
}

impl Refusal {
    pub(super) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    /// An `ErrorResponse`, as a server refusing the connection sends it.
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        for (field, value) in [
            (b'S', "FATAL"),
            (b'V', "FATAL"),
            (b'C', self.code),
            (b'M', self.message.as_str()),
        ] {
            body.push(field);
            body.extend(value.bytes().filter(|byte| *byte != 0));
            body.push(0);
        }
        body.push(0);
        let mut message = vec![b'E'];
        message.extend(((body.len() + 4) as u32).to_be_bytes());
        message.extend(body);
        message
    }
}

pub(super) enum First {
    Startup(Startup),
    /// A `CancelRequest`, whole.
    Cancel(Vec<u8>),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Startup {
    pub(super) protocol: u32,
    pub(super) parameters: Vec<(String, String)>,
}

impl Startup {
    /// The message, with `user` and `database` replaced and our
    /// `application_name` before the client's. Everything else the client
    /// asked for (`options`, …) is kept.
    pub(super) fn encode_as(
        &self,
        user: &str,
        database: &str,
        application: &ApplicationName,
    ) -> Vec<u8> {
        let mut body = self.protocol.to_be_bytes().to_vec();
        let client = self.parameter("application_name");
        let application = application.with_client(client);
        let forced = [
            ("user", user),
            ("database", database),
            ("application_name", application.as_str()),
        ];
        let kept = self
            .parameters
            .iter()
            .filter(|(name, _)| !forced.iter().any(|(forced, _)| name == forced))
            .map(|(name, value)| (name.as_str(), value.as_str()));
        for (name, value) in forced.into_iter().chain(kept) {
            body.extend(name.bytes());
            body.push(0);
            body.extend(value.bytes());
            body.push(0);
        }
        body.push(0);
        let mut message = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        message.extend(body);
        message
    }

    fn parameter(&self, name: &str) -> Option<&str> {
        let found = self.parameters.iter().find(|(given, _)| given == name);
        found.map(|(_, value)| value.as_str())
    }
}

pub(super) fn parse_startup(body: &[u8]) -> Option<Startup> {
    let protocol = u32::from_be_bytes(body.get(..4)?.try_into().ok()?);
    if protocol >> 16 != 3 {
        return None;
    }
    // `name\0value\0` pairs, then one more `\0`.
    let pairs = body[4..].strip_suffix(&[0])?;
    let mut parameters = Vec::new();
    if !pairs.is_empty() {
        let words: Vec<&[u8]> = pairs.strip_suffix(&[0])?.split(|byte| *byte == 0).collect();
        for pair in words.chunks(2) {
            let [name, value] = pair else { return None };
            if name.is_empty() {
                return None;
            }
            parameters.push((
                String::from_utf8(name.to_vec()).ok()?,
                String::from_utf8(value.to_vec()).ok()?,
            ));
        }
    }
    Some(Startup {
        protocol,
        parameters,
    })
}

/// Reads up to the startup message, answering "no" to the offers of
/// encryption: on the loopback there is nobody to hide from, and the
/// tunnel has no certificate a client would trust.
pub(super) async fn read_first<S>(stream: &mut S) -> std::result::Result<First, Refusal>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let gone = |_| Refusal::new(GONE, "the client closed before its startup");
    loop {
        let mut header = [0u8; 4];
        stream.read_exact(&mut header).await.map_err(gone)?;
        let length = u32::from_be_bytes(header) as usize;
        if !(8..=MAX_STARTUP_LEN).contains(&length) {
            return Err(Refusal::new(
                PROTOCOL_VIOLATION,
                "this is not a PostgreSQL client",
            ));
        }
        let mut body = vec![0u8; length - 4];
        stream.read_exact(&mut body).await.map_err(gone)?;
        match u32::from_be_bytes([body[0], body[1], body[2], body[3]]) {
            SSL_REQUEST | GSSENC_REQUEST => stream.write_all(b"N").await.map_err(gone)?,
            CANCEL_REQUEST => {
                let mut message = header.to_vec();
                message.extend(body);
                return Ok(First::Cancel(message));
            }
            _ => {
                return parse_startup(&body).map(First::Startup).ok_or_else(|| {
                    Refusal::new(PROTOCOL_VIOLATION, "unsupported PostgreSQL startup message")
                });
            }
        }
    }
}
