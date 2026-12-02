//! Wire types of the control API, shared by `pgated` and the CLI.

use serde::{Deserialize, Serialize};

/// Body of `POST /api/v1/certs`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CertRequest {
    /// PKCS#10 request (PEM). Only its public key is used: the identity comes
    /// from the caller's token.
    pub csr: String,
    /// Requested lifetime. The server caps it and applies its own default
    /// when absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<u64>,
}

/// Answer of `POST /api/v1/certs`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CertResponse {
    /// The signed user certificate (PEM).
    pub certificate: String,
    /// The CA certificates that sign user certificates (PEM bundle).
    pub ca_chain: String,
    /// Serial number: 32 lowercase hexadecimal characters.
    pub serial: String,
    /// End of validity, in seconds since the Unix epoch.
    pub not_after: u64,
}

/// Answer of `GET /api/v1/ca`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CaResponse {
    /// The CA certificates that sign user certificates (PEM bundle).
    pub ca_chain: String,
}
