//! Upstream SSH client connecting `pgated` to a target host with:
//! - Strict host key / host certificate verification (`TargetHostVerify`),
//! - Ephemeral per-session OpenSSH user certificate signed by `upstream_ca`.

use std::sync::Arc;

use pgate_ca::SshTrustStore;
use russh::client::{self, AuthResult, Handle};
use russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use ssh_key::PrivateKey;

use super::ca::LoadedSshCa;
use super::catalog::{SshHost, TargetHostVerify};

/// Client handler enforcing strict upstream host key / certificate verification.
pub struct UpstreamHandler {
    host_name: String,
    verify: TargetHostVerify,
    host_ca: Option<SshTrustStore>,
}

impl client::Handler for UpstreamHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let ok = match (&self.verify, server_public_key) {
            (TargetHostVerify::Pinned(pinned), PublicKeyOrCertificate::PublicKey { key, .. }) => {
                key.key_data() == pinned.key_data()
            }
            (
                TargetHostVerify::PinnedOrHostCa { pinned, .. },
                PublicKeyOrCertificate::PublicKey { key, .. },
            ) => key.key_data() == pinned.key_data(),
            (
                TargetHostVerify::HostCa { principals }
                | TargetHostVerify::PinnedOrHostCa { principals, .. },
                PublicKeyOrCertificate::Certificate(cert),
            ) => self
                .host_ca
                .as_ref()
                .is_some_and(|ca| ca.verify_host(cert, principals).is_ok()),
            _ => false,
        };
        if !ok {
            tracing::warn!(
                target: "pgate::audit",
                event = "ssh_host_key_mismatch",
                host = %self.host_name,
                "upstream SSH host key or certificate rejected"
            );
        }
        Ok(ok)
    }
}

/// Connects to `host` as `os_user`, authenticating with an ephemeral Ed25519
/// keypair and OpenSSH certificate minted by `ca.upstream_ca`.
pub async fn connect(
    host: &SshHost,
    os_user: &str,
    username: &str,
    session_id: &str,
    allow_port_forwarding: bool,
    ca: &LoadedSshCa,
) -> Result<Handle<UpstreamHandler>, String> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| format!("random source: {e}"))?;
    let ephemeral_key = PrivateKey::new(
        ssh_key::private::Ed25519Keypair::from_seed(&seed).into(),
        "pgate-ephemeral",
    )
    .map_err(|e| format!("ephemeral key: {e}"))?;

    let key_id = format!("pgate:{username}:{session_id}");
    let cert = ca
        .upstream_ca
        .sign_upstream_key(
            ephemeral_key.public_key(),
            os_user,
            &key_id,
            allow_port_forwarding,
            ca.upstream_cert_ttl,
        )
        .map_err(|e| format!("upstream SSH cert signing failed: {e}"))?;

    let mut config = client::Config::default();
    config.inactivity_timeout = Some(std::time::Duration::from_secs(3600));
    let config = Arc::new(config);
    let handler = UpstreamHandler {
        host_name: host.name.to_string(),
        verify: host.verify.clone(),
        host_ca: ca.host_ca.clone(),
    };

    let addr = (host.address.as_str(), host.port);
    let mut session = tokio::time::timeout(
        host.connect_timeout,
        client::connect(config, addr, handler),
    )
    .await
    .map_err(|_| format!("timeout connecting to {}:{}", host.address, host.port))?
    .map_err(|e| format!("upstream SSH connect failed: {e}"))?;

    let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(ephemeral_key), None);
    let auth = tokio::time::timeout(
        host.connect_timeout,
        session.authenticate_openssh_cert(os_user, key_with_alg, cert),
    )
    .await
    .map_err(|_| "timeout authenticating to upstream SSH host".to_owned())?
    .map_err(|e| format!("upstream SSH auth failed: {e}"))?;

    match auth {
        AuthResult::Success => Ok(session),
        AuthResult::Failure { .. } => {
            Err(format!("upstream host {} rejected ephemeral SSH certificate for {os_user}", host.name))
        }
    }
}
