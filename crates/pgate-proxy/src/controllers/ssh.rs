//! SSH bastion control API: OpenSSH certificate issuance, public CA info,
//! and accessible SSH hosts.

use std::time::{Duration, UNIX_EPOCH};

use pgate_ca::CaError;
use pgate_common::ssh::{
    SshCaResponse, SshCertBody, SshCertRequest, SshCertResponse, SshHostsResponse,
};
use r2e::prelude::*;

use crate::config::PgateSettings;
use crate::controllers::certs::ensure_unlocked;
use crate::locks::Locks;
use crate::rate_limit::{ApiRateLimit, CertRateLimit};
use crate::security::PgateIdentity;
use crate::ssh::{SshCa, SshCatalog, SshPolicy};

#[controller(path = "/api/v1/ssh")]
pub struct SshController {
    #[inject(identity)]
    user: PgateIdentity,
    #[inject]
    ssh_ca: SshCa,
    #[inject]
    catalog: SshCatalog,
    #[inject]
    policy: SshPolicy,
    #[inject]
    locks: Locks,
    #[inject]
    settings: PgateSettings,
}

#[routes]
impl SshController {
    /// Signs the caller's OpenSSH public key into a short-lived user certificate.
    #[post("/certs")]
    #[guard(CertRateLimit::spec())]
    async fn issue(
        &self,
        peer: PeerAddr,
        headers: HeaderMap,
        Json(body): Json<SshCertBody>,
    ) -> Result<(StatusCode, Json<SshCertResponse>), HttpError> {
        self.issue_ssh_cert(self.user.identity(), self.user.issued_at(), peer, headers, body)
            .await
    }

    /// Public bastion host key and Host CA public key for `known_hosts`.
    #[get("/ca")]
    #[anonymous]
    async fn ca(&self) -> Result<Json<SshCaResponse>, HttpError> {
        let Some(loaded) = self.ssh_ca.get() else {
            return Err(HttpError::not_found("SSH bastion is not enabled"));
        };
        Ok(Json(SshCaResponse {
            bastion_host_key: Some(loaded.bastion_public_key.clone()),
            host_ca_public_key: loaded.host_ca_public_key.clone(),
        }))
    }

    /// Lists SSH hosts and OS logins the caller may connect to.
    #[get("/hosts")]
    #[guard(ApiRateLimit::spec())]
    async fn hosts(&self) -> Result<Json<SshHostsResponse>, HttpError> {
        if !self.ssh_ca.enabled() {
            return Err(HttpError::not_found("SSH bastion is not enabled"));
        }
        let identity = self.user.identity();
        ensure_unlocked(&self.locks, &identity.sub).map_err(|(_, err)| err)?;
        let (current, _) = self
            .locks
            .memberships()
            .current(identity, self.user.issued_at());
        let hosts = self.policy.hosts_for(&current, &self.catalog);
        Ok(Json(SshHostsResponse { hosts }))
    }
}

impl SshController {
    async fn issue_ssh_cert(
        &self,
        identity: &pgate_common::Identity,
        token_issued_at: u64,
        peer: PeerAddr,
        headers: HeaderMap,
        body: SshCertBody,
    ) -> Result<(StatusCode, Json<SshCertResponse>), HttpError> {
        let Some(loaded) = self.ssh_ca.get() else {
            return Err(HttpError::not_found("SSH bastion is not enabled"));
        };
        let client_ip =
            crate::security::client_ip(self.settings.api.trust_forwarded_for, &headers, peer.0)
                .map(|ip| ip.to_string())
                .unwrap_or_else(|| "unknown".into());

        if let Err((reason, refusal)) = ensure_unlocked(&self.locks, &identity.sub) {
            tracing::warn!(
                target: "pgate::audit",
                event = "ssh_cert_refused",
                reason,
                sub = %identity.sub,
                username = %identity.username,
                client_ip = %client_ip,
                "SSH certificate refused"
            );
            return Err(refusal);
        }
        self.locks.remember(identity).await;

        let request = SshCertRequest::try_from(body)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;

        let (current, _) = self.locks.memberships().current(identity, token_issued_at);
        let max_ttl = loaded.user_cert_ttl;
        let ttl = match request.ttl_secs {
            None => max_ttl,
            Some(secs) => Duration::from_secs(secs.get()).min(max_ttl),
        };

        let issued = loaded
            .user_ca
            .sign_user_key(&request.public_key, &current, ttl)
            .map_err(|error| match error {
                CaError::InvalidCsr(_) | CaError::InvalidRequest(_) => {
                    HttpError::bad_request(error.to_string())
                }
                CaError::IdentityTooLarge(_) => HttpError::forbidden(error.to_string()),
                other => {
                    tracing::error!(error = %other, "SSH certificate signing failed");
                    HttpError::internal("SSH certificate signing failed")
                }
            })?;

        let not_after = issued
            .not_after
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        self.locks.memberships().record(&current, not_after).await;
        tracing::info!(
            target: "pgate::audit",
            event = "ssh_cert_issued",
            sub = %current.sub,
            username = %current.username,
            serial = %issued.serial,
            not_after,
            client_ip = %client_ip,
            acr = current.authentication.acr.as_ref().map(|acr| acr.as_str()),
            auth_time = current.authentication.at,
            "SSH certificate issued"
        );

        Ok((
            StatusCode::OK,
            Json(SshCertResponse {
                certificate: issued.certificate,
                serial: issued.serial,
                not_after,
                principals: issued.principals,
            }),
        ))
    }
}
