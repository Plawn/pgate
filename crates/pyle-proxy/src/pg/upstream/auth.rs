//! The authentication exchange with a target, on `pyled`'s side.
//!
//! SCRAM-SHA-256, or nothing at all when the target has already recognised
//! the certificate of the TLS handshake (`cert`): a method that would put the
//! password itself, or an MD5 of it, on the wire is refused. The one thing
//! sent in clear is the token of a session (`rds-iam`), which is what its
//! target asks for, over a TLS connection whose certificate was verified.

use postgres_protocol::authentication::sasl::{ChannelBinding, SCRAM_SHA_256, ScramSha256};

use super::token::SessionToken;
use super::{UpstreamAuth, UpstreamError};

/// What an `Authentication*` message of the target calls for.
pub(super) enum Step {
    /// A message to send back.
    Reply(zeroize::Zeroizing<Vec<u8>>),
    /// Nothing to send: the target speaks next.
    Wait,
    /// `AuthenticationOk`, and it can be believed.
    Done,
}

pub(super) struct Authentication<'a> {
    role: &'a str,
    auth: &'a UpstreamAuth,
    /// Resolved password for this handshake (supports live secret rotation).
    password: Option<secrecy::SecretString>,
    /// The token signed for this session, until it is sent.
    token: Option<SessionToken>,
    scram: Option<ScramSha256>,
    /// SCRAM also authenticates the server: its last message must be checked
    /// before an `AuthenticationOk` means anything.
    scram_pending: bool,
}

impl<'a> Authentication<'a> {
    pub(super) fn new(
        role: &'a str,
        auth: &'a UpstreamAuth,
        password: Option<secrecy::SecretString>,
        token: Option<SessionToken>,
    ) -> Self {
        Self {
            role,
            auth,
            password,
            token,
            scram: None,
            scram_pending: false,
        }
    }

    /// Takes the body of one `Authentication*` (`R`) message.
    pub(super) fn step(&mut self, body: &[u8]) -> Result<Step, UpstreamError> {
        if body.len() < 4 {
            return Err(UpstreamError::Protocol("short authentication message"));
        }
        let (code, data) = body.split_at(4);
        match u32::from_be_bytes([code[0], code[1], code[2], code[3]]) {
            0 if self.scram_pending => Err(refused("the target skipped the end of SCRAM")),
            0 => Ok(Step::Done),
            10 => self.start_scram(data).map(Step::Reply),
            11 => {
                let client = self
                    .scram
                    .as_mut()
                    .ok_or(UpstreamError::Protocol("SASL continuation out of order"))?;
                client
                    .update(data)
                    .map_err(|e| UpstreamError::Auth(format!("SCRAM: {e}")))?;
                Ok(Step::Reply(frontend_message(b'p', client.message())))
            }
            12 => {
                let client = self
                    .scram
                    .as_mut()
                    .ok_or(UpstreamError::Protocol("SASL final out of order"))?;
                client
                    .finish(data)
                    .map_err(|e| UpstreamError::Auth(format!("SCRAM: {e}")))?;
                self.scram_pending = false;
                Ok(Step::Wait)
            }
            3 => match self.token.take() {
                Some(token) => {
                    let mut password =
                        zeroize::Zeroizing::new(Vec::with_capacity(token.as_bytes().len() + 1));
                    password.extend_from_slice(token.as_bytes());
                    password.push(0);
                    Ok(Step::Reply(frontend_message(b'p', &password)))
                }
                None => Err(refused("the target asks for a cleartext password")),
            },
            5 => Err(refused("the target asks for an MD5 password")),
            other => Err(UpstreamError::Auth(format!(
                "the target asks for authentication method {other}, which pyle does not speak"
            ))),
        }
    }

    /// `AuthenticationSASL`: the mechanisms the target offers.
    fn start_scram(
        &mut self,
        mechanisms: &[u8],
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, UpstreamError> {
        let offered = mechanisms
            .split(|&b| b == 0)
            .any(|mechanism| mechanism == SCRAM_SHA_256.as_bytes());
        if !offered {
            return Err(refused("the target offers no SCRAM-SHA-256"));
        }
        let password = match self.auth {
            UpstreamAuth::Password(_) => self
                .password
                .as_ref()
                .map(secrecy::ExposeSecret::expose_secret)
                .ok_or_else(|| UpstreamError::Auth("password unavailable".into()))?,
            UpstreamAuth::Certificate(_) => {
                return Err(UpstreamError::Auth(format!(
                    "the target asks role `{}` for a password: its pg_hba.conf does not \
                     answer this connection with `cert`",
                    self.role
                )));
            }
            UpstreamAuth::Token(_) => {
                return Err(UpstreamError::Auth(format!(
                    "the target asks role `{}` for its password, not for a token: the \
                     role is not set for IAM authentication there (`GRANT rds_iam`)",
                    self.role
                )));
            }
            UpstreamAuth::None => {
                return Err(UpstreamError::Auth(format!(
                    "the target asks for a password and role `{}` has none configured",
                    self.role
                )));
            }
        };
        // No channel binding: the target's certificate has just been
        // verified, which is what binding protects.
        let client = ScramSha256::new(password.as_bytes(), ChannelBinding::unsupported());
        let mut initial = SCRAM_SHA_256.as_bytes().to_vec();
        initial.push(0);
        initial.extend((client.message().len() as u32).to_be_bytes());
        initial.extend(client.message());
        self.scram = Some(client);
        self.scram_pending = true;
        Ok(frontend_message(b'p', &initial))
    }
}

fn refused(what: &str) -> UpstreamError {
    UpstreamError::Auth(what.into())
}

fn frontend_message(tag: u8, body: &[u8]) -> zeroize::Zeroizing<Vec<u8>> {
    let mut message = zeroize::Zeroizing::new(Vec::with_capacity(body.len() + 5));
    message.push(tag);
    message.extend(((body.len() + 4) as u32).to_be_bytes());
    message.extend(body);
    message
}
