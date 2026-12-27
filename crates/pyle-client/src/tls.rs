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
