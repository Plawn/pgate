//! What this binary offers when it opens a TLS connection: the hybrid
//! post-quantum key exchange first, the classical ones behind it. No
//! setting here: the server decides, by taking the hybrid or by refusing
//! what is not (`tls_key_exchange: require-pq` on the PostgreSQL port).

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};

/// The provider of the tunnel and of the HTTP client.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        ..aws_lc_rs::default_provider()
    })
}

/// Profile files and in-memory leases use the same gateway trust policy.
/// An explicit CA replaces the platform trust store, even if it is empty.
pub(crate) fn tunnel_config(
    key: Arc<rustls::sign::CertifiedKey>,
    anchors: Option<Vec<rustls::pki_types::CertificateDer<'static>>>,
) -> Result<rustls::ClientConfig, rustls::Error> {
    use rustls_platform_verifier::BuilderVerifierExt;
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?;
    let builder = match anchors {
        Some(anchors) => {
            let mut roots = rustls::RootCertStore::empty();
            for anchor in anchors {
                roots.add(anchor)?;
            }
            builder.with_root_certificates(roots)
        }
        None => builder.with_platform_verifier()?,
    };
    Ok(builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key))))
}
