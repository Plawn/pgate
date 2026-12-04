//! The client side of TLS towards a [`Server`]: what a libpq does before
//! the PostgreSQL startup.

use std::sync::Arc;

use pgate_proxy::config::KeyExchange;
use pgate_proxy::pg::kx;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;

use super::pg::{ClientCert, SSL_REQUEST, Server};

impl Server {
    pub async fn tcp(&self) -> TcpStream {
        TcpStream::connect(self.addr).await.unwrap()
    }

    /// The path every libpq takes: `SSLRequest`, `S`, TLS.
    pub async fn tls(&self, cert: Option<&ClientCert>) -> TlsStream<TcpStream> {
        let mut tcp = self.tcp().await;
        tcp.write_all(&SSL_REQUEST).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), b'S');
        self.tls_over(tcp, cert, true).await.unwrap()
    }

    /// The same, by a client whose key exchange is `key_exchange`: one that
    /// does not know the hybrid exchange is `KeyExchange::Classical`.
    pub async fn tls_with(
        &self,
        cert: Option<&ClientCert>,
        key_exchange: KeyExchange,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let mut tcp = self.tcp().await;
        tcp.write_all(&SSL_REQUEST).await.unwrap();
        assert_eq!(tcp.read_u8().await.unwrap(), b'S');
        self.tls_as(tcp, cert, true, key_exchange).await
    }

    pub async fn tls_over(
        &self,
        tcp: TcpStream,
        cert: Option<&ClientCert>,
        alpn: bool,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        self.tls_as(tcp, cert, alpn, KeyExchange::PreferPq).await
    }

    async fn tls_as(
        &self,
        tcp: TcpStream,
        cert: Option<&ClientCert>,
        alpn: bool,
        key_exchange: KeyExchange,
    ) -> std::io::Result<TlsStream<TcpStream>> {
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(self.server_cert.as_bytes()).unwrap())
            .unwrap();
        let builder = ClientConfig::builder_with_provider(kx::provider(key_exchange))
            .with_protocol_versions(kx::versions(key_exchange))
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match cert {
            Some(cert) => builder
                .with_client_auth_cert(
                    vec![CertificateDer::from_pem_slice(cert.cert_pem.as_bytes()).unwrap()],
                    PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).unwrap(),
                )
                .unwrap(),
            None => builder.with_no_client_auth(),
        };
        if alpn {
            config.alpn_protocols = vec![b"postgresql".to_vec()];
        }
        TlsConnector::from(Arc::new(config))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
    }
}
