//! SSH bastion control API: OpenSSH certificate issuance, public CA info,
//! and accessible SSH hosts.

use std::time::UNIX_EPOCH;

use pyle_common::ssh::{
    SshCaResponse, SshCertBody, SshCertRequest, SshCertResponse, SshHostsResponse,
};
use r2e::prelude::*;

use super::{
    access::caller,
    issuance::{self, Kind},
};
use crate::config::PyleSettings;
use crate::locks::Locks;
use crate::rate_limit::{ApiRateLimit, CertRateLimit};
use crate::security::PyleIdentity;
use crate::ssh::{SshCa, SshCatalog, SshPolicy};

#[controller(path = "/api/v1/ssh")]
pub struct SshController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    ssh_ca: SshCa,
    #[inject]
    catalog: SshCatalog,
    #[inject]
    policy: SshPolicy,
    #[inject]
    locks: Locks,
    #[inject]
    settings: PyleSettings,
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
        self.issue_ssh_cert(&self.user, peer, headers, body).await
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
        let current = caller(&self.user, &self.locks)?;
        let hosts = self.policy.hosts_for(&current, &self.catalog);
        Ok(Json(SshHostsResponse { hosts }))
    }
}

impl SshController {
    async fn issue_ssh_cert(
        &self,
        caller: &PyleIdentity,
        peer: PeerAddr,
        headers: HeaderMap,
        body: SshCertBody,
    ) -> Result<(StatusCode, Json<SshCertResponse>), HttpError> {
        let Some(loaded) = self.ssh_ca.get() else {
            return Err(HttpError::not_found("SSH bastion is not enabled"));
        };
        let identity = caller.identity();
        let client_ip = issuance::client_ip(self.settings.api.trust_forwarded_for, &headers, peer);
        Kind::Ssh.check_lock(&self.locks, identity, &client_ip)?;
        self.locks.remember(identity).await;

        let request = SshCertRequest::try_from(body)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;

        let (current, _) = self
            .locks
            .memberships()
            .current(identity, caller.issued_at());
        let ttl = issuance::ttl(loaded.user_cert_ttl, request.ttl_secs);

        let issued = loaded
            .user_ca
            .sign_user_key(&request.public_key, &current, ttl)
            .map_err(|error| Kind::Ssh.signing_error(error))?;

        let not_after = issued
            .not_after
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        self.locks.memberships().record(&current, not_after).await;
        tracing::info!(
            target: "pyle::audit",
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
