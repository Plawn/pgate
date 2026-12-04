//! `tls_key_exchange`: whether a TLS link of `pgated` uses a post-quantum
//! key exchange.

use serde::Deserialize;

/// What a TLS link accepts to agree on its session keys.
///
/// The hybrid exchange (X25519MLKEM768) protects what is recorded today from
/// a quantum computer of tomorrow. It only exists in TLS 1.3.
#[derive(Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum KeyExchange {
    /// Hybrid when the peer knows it, classical otherwise.
    #[default]
    PreferPq,
    /// Hybrid or nothing: a peer without it is refused, and so is TLS 1.2.
    RequirePq,
    /// Classical only (X25519, P-256, P-384).
    Classical,
}

impl KeyExchange {
    /// The value as written in the configuration.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreferPq => "prefer-pq",
            Self::RequirePq => "require-pq",
            Self::Classical => "classical",
        }
    }
}
