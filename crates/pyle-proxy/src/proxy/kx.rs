//! From a [`KeyExchange`] policy to what rustls is given: the only place
//! that names key exchange groups.

use std::sync::Arc;

use rustls::SupportedProtocolVersion;
use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::version::{TLS12, TLS13};

use crate::config::KeyExchange;

/// The crypto provider of a link under `policy`, groups in order of
/// preference. Named explicitly: with several crypto backends in the
/// dependency tree rustls has no default provider.
pub fn provider(policy: KeyExchange) -> Arc<CryptoProvider> {
    let kx_groups = match policy {
        KeyExchange::PreferPq => vec![
            kx_group::X25519MLKEM768,
            kx_group::X25519,
            kx_group::SECP256R1,
            kx_group::SECP384R1,
        ],
        KeyExchange::RequirePq => vec![kx_group::X25519MLKEM768],
        KeyExchange::Classical => {
            vec![kx_group::X25519, kx_group::SECP256R1, kx_group::SECP384R1]
        }
    };
    Arc::new(CryptoProvider {
        kx_groups,
        ..aws_lc_rs::default_provider()
    })
}

static TLS13_ONLY: [&SupportedProtocolVersion; 1] = [&TLS13];
static TLS12_AND_13: [&SupportedProtocolVersion; 2] = [&TLS13, &TLS12];

/// The protocol versions of a link under `policy`: the hybrid exchange does
/// not exist in TLS 1.2, which would be a way around `require-pq`.
pub fn versions(policy: KeyExchange) -> &'static [&'static SupportedProtocolVersion] {
    match policy {
        KeyExchange::RequirePq => &TLS13_ONLY,
        KeyExchange::PreferPq | KeyExchange::Classical => &TLS12_AND_13,
    }
}
