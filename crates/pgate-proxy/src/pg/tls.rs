//! TLS on the PostgreSQL port.
//!
//! The handshake asks for a client certificate but does not judge it: a
//! client with an expired certificate, or none, still completes the handshake
//! and is then told why it is refused, in a PostgreSQL `ErrorResponse` it
//! will display. A TLS alert would only show as "sslv3 alert certificate
//! expired". The certificate is verified against the user CAs by the session,
//! before anything else happens on the connection (`pg::session`).

use std::sync::Arc;

use r2e::prelude::*;
use rustls::crypto::WebPkiSupportedAlgorithms;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use tokio_rustls::TlsAcceptor;

use crate::config::PgateSettings;

/// ALPN protocol of PostgreSQL, mandatory for direct TLS (PostgreSQL 17+).
pub const ALPN_POSTGRESQL: &[u8] = b"postgresql";

/// The server side of TLS on the PostgreSQL port.
#[derive(Clone)]
pub struct PgTls {
    config: Arc<ServerConfig>,
    /// What clients verify the server certificate against, when they cannot
    /// rely on their system trust store.
    ca_pem: Option<Arc<str>>,
}

impl PgTls {
    /// `cert_chain_pem`: the server certificate first, then its intermediates.
    pub fn from_pem(cert_chain_pem: &str, key_pem: &str) -> Result<Self, String> {
        let chain = CertificateDer::pem_slice_iter(cert_chain_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("server certificate: {e}"))?;
        if chain.is_empty() {
            return Err("server certificate: no certificate found".into());
        }
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
            .map_err(|e| format!("server private key: {e}"))?;

        // Named explicitly: with several crypto backends in the dependency
        // tree rustls has no default provider.
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = Arc::new(DeferredClientAuth {
            algorithms: provider.signature_verification_algorithms,
        });
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|e| format!("server certificate and key: {e}"))?;
        config.alpn_protocols = vec![ALPN_POSTGRESQL.to_vec()];
        Ok(Self {
            config: Arc::new(config),
            ca_pem: None,
        })
    }

    /// Advertises `ca_pem` (one or more CA certificates) as the trust anchor
    /// of the server certificate.
    pub fn with_ca(mut self, ca_pem: &str) -> Result<Self, String> {
        let certificates = CertificateDer::pem_slice_iter(ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("server CA: {e}"))?;
        if certificates.is_empty() {
            return Err("server CA: no certificate found".into());
        }
        self.ca_pem = Some(ca_pem.into());
        Ok(self)
    }

    pub fn ca_pem(&self) -> Option<&str> {
        self.ca_pem.as_deref()
    }

    pub fn acceptor(&self) -> TlsAcceptor {
        TlsAcceptor::from(self.config.clone())
    }
}

/// Requests a client certificate and checks only that the client holds its
/// private key. Whether the certificate is one of ours is decided right after
/// the handshake, see the module documentation.
#[derive(Debug)]
struct DeferredClientAuth {
    algorithms: WebPkiSupportedAlgorithms,
}

impl ClientCertVerifier for DeferredClientAuth {
    fn offer_client_auth(&self) -> bool {
        true
    }

    fn client_auth_mandatory(&self) -> bool {
        false
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, rustls::Error> {
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

fn read(path: &str, what: &str) -> Result<String, BootError> {
    std::fs::read_to_string(path).map_err(|e| format!("{what} {path}: {e}").into())
}

#[producer]
pub async fn load_pg_tls(settings: PgateSettings) -> Result<PgTls, BootError> {
    let listener = &settings.listener;
    let (Some(cert), Some(key)) = (&listener.tls_cert, &listener.tls_key) else {
        return Err(
            "pgate.listener.tls_cert and pgate.listener.tls_key are not set: the PostgreSQL \
             port only speaks TLS"
                .into(),
        );
    };
    let tls = PgTls::from_pem(
        &read(cert, "server certificate")?,
        &read(key, "server private key")?,
    )
    .map_err(|e| format!("PostgreSQL port TLS ({cert}): {e}"))?;
    // An empty path is an unset `${PGATE_PG_TLS_CA:}`.
    match listener.tls_ca.as_deref().filter(|path| !path.is_empty()) {
        Some(ca) => tls
            .with_ca(&read(ca, "server CA")?)
            .map_err(|e| format!("PostgreSQL port TLS ({ca}): {e}").into()),
        None => Ok(tls),
    }
}
