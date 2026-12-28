use std::time::UNIX_EPOCH;

use super::{
    access::ensure_unlocked,
    issuance::{self, Kind},
};
use pyle_common::api::{AuthConfigResponse, CaResponse, CertBody, CertRequest, CertResponse};
use r2e::prelude::*;

use crate::ca::UserCa;
use crate::config::PyleSettings;
use crate::locks::Locks;
use crate::metrics::METRICS;
use crate::rate_limit::CertRateLimit;
use crate::security::PyleIdentity;

#[derive(serde::Serialize)]
#[serde(untagged)]
enum Issuance {
    Certificate(CertResponse),
    Challenge(pyle_common::devices::DeviceChallenge),
}

/// Certificate issuance. Every route needs a valid Keycloak access token,
/// except the ones marked `#[anonymous]`.
#[controller(path = "/api/v1")]
pub struct CertsController {
    #[inject(identity)]
    user: PyleIdentity,
    #[inject]
    ca: UserCa,
    #[inject]
    policy: crate::policy::Policy,
    #[inject]
    targets: crate::pg::upstream::Targets,
    #[inject]
    locks: Locks,
    #[inject]
    settings: PyleSettings,
    #[inject]
    attestation: crate::attestation::Attestation,
    #[inject]
    mdm: crate::mdm::MdmVerifier,
}

#[routes]
impl CertsController {
    #[post("/certs/challenge")]
    #[guard(crate::rate_limit::ApiRateLimit::spec())]
    async fn challenge(&self) -> Result<Json<pyle_common::api::TpmChallenge>, HttpError> {
        let sub = &self.user.identity().sub;
        ensure_unlocked(&self.locks, sub).map_err(|(_, err)| err)?;
        self.attestation.challenge(sub.as_str()).await.map(Json)
    }

    /// Signs the caller's CSR into a short-lived certificate carrying the
    /// identity found in the token.
    #[post("/certs")]
    #[guard(CertRateLimit::spec())]
    async fn issue(
        &self,
        peer: PeerAddr,
        headers: HeaderMap,
        Json(body): Json<CertBody>,
    ) -> Result<(StatusCode, Json<Issuance>), HttpError> {
        self.issue_certificate(&self.user, peer, headers, body)
            .await
    }

    // Only the first leg can create a single-use challenge and spends the
    // certificate budget. Completion always requires that challenge.
    #[post("/certs/device")]
    #[guard(crate::rate_limit::ApiRateLimit::spec())]
    async fn complete_device(
        &self,
        peer: PeerAddr,
        headers: HeaderMap,
        Json(body): Json<CertBody>,
    ) -> Result<(StatusCode, Json<Issuance>), HttpError> {
        if body.device.is_none() {
            return Err(HttpError::bad_request("device proof required"));
        }
        self.issue_certificate(&self.user, peer, headers, body)
            .await
    }

    #[get("/devices")]
    #[guard(crate::rate_limit::ApiRateLimit::spec())]
    async fn devices(&self) -> Result<Json<pyle_common::devices::Inventory>, HttpError> {
        let sub = &self.user.identity().sub;
        ensure_unlocked(&self.locks, sub).map_err(|(_, err)| err)?;
        crate::devices::inventory(self.locks.store(), Some(sub.as_str()))
            .await
            .map(Json)
    }

    /// The CA certificates, public by nature: no token needed.
    #[get("/ca")]
    #[anonymous]
    async fn ca(&self) -> Json<CaResponse> {
        Json(CaResponse {
            ca_chain: self.ca.chain_pem().to_owned(),
        })
    }

    /// Where the CLI logs in. Public: it is needed before any token exists.
    #[get("/auth")]
    #[anonymous]
    async fn auth_config(&self) -> Json<AuthConfigResponse> {
        Json(AuthConfigResponse {
            issuer: self.settings.auth.issuer.clone(),
            client_id: self.settings.auth.cli_client_id.clone(),
        })
    }
}

impl CertsController {
    async fn issue_certificate(
        &self,
        caller: &PyleIdentity,
        peer: PeerAddr,
        headers: HeaderMap,
        body: CertBody,
    ) -> Result<(StatusCode, Json<Issuance>), HttpError> {
        let identity = caller.identity();
        let token_issued_at = caller.issued_at();
        let client_ip = issuance::client_ip(self.settings.api.trust_forwarded_for, &headers, peer);
        Kind::Database.check_lock(&self.locks, identity, &client_ip)?;
        // From now on an administrator can lock this user by name.
        self.locks.remember(identity).await;

        let request = CertRequest::try_from(body)
            .map_err(|error| HttpError::bad_request(error.to_string()))?;
        let store = self.locks.store();
        if store.devices.enabled() && request.device_capable && request.device.is_none() {
            let challenge = crate::devices::challenge(store, identity.sub.as_str()).await?;
            return Ok((StatusCode::ACCEPTED, Json(Issuance::Challenge(challenge))));
        }
        if let Err(error) = self
            .attestation
            .check(identity.sub.as_str(), &request)
            .await
        {
            METRICS
                .certs_refused
                .with_label_values(&["attestation"])
                .inc();
            tracing::warn!(target: "pyle::audit", event="cert_refused", reason="attestation", sub=%identity.sub, client_ip=%client_ip, "certificate refused");
            return Err(error);
        }
        let device = crate::devices::bind(store, identity, &request, &self.mdm)
            .await
            .inspect_err(|_| {
                METRICS.certs_refused.with_label_values(&["device"]).inc();
                tracing::warn!(
                    target: "pyle::audit",
                    event = "cert_refused",
                    sub = %identity.sub,
                    reason = "device",
                    "device refused"
                );
            })?;
        // A delegation names its exact destination at issuance. Enforce the
        // same device posture here and again at SQL startup and during use.
        if let Some(scope) = &request.delegation
            && !store
                .device_allowed(
                    &identity.clone().with_device(device.clone()),
                    scope.database.as_str(),
                    scope.role.as_str(),
                )
                .await
        {
            METRICS.certs_refused.with_label_values(&["device"]).inc();
            tracing::warn!(
                target: "pyle::audit",
                event = "delegation_refused",
                reason = "device",
                sub = %identity.sub,
                database = %scope.database,
                role = %scope.role,
                "device does not meet delegation requirements"
            );
            return Err(HttpError::forbidden(
                "device does not meet delegation requirements",
            ));
        }
        // Re-check locks after async attestation/device steps to close the
        // concurrent-lock race window, and strip any groups withdrawn since
        // this JWT was issued so a stale token cannot mint a fresh cert with
        // revoked groups.
        Kind::Database.check_lock(&self.locks, identity, &client_ip)?;
        let (current, _) = self.locks.memberships().current(identity, token_issued_at);
        let mut bound = current.with_device(device);
        if let Some(scope) = request.delegation {
            // No temporary or implicit roles. The same parent subject and
            // device keep the ordinary withdrawal, lock and quarantine paths.
            let eligible = self
                .targets
                .get(&scope.database)
                .is_some_and(|target| target.delegatable(&scope.role));
            if !eligible || !self.policy.holds(&bound, &scope.database, &scope.role) {
                tracing::warn!(target:"pyle::audit", event="delegation_refused",sub=%bound.sub,database=%scope.database,role=%scope.role,"delegation refused");
                return Err(HttpError::forbidden(
                    "delegation requires a permanent read-only PostgreSQL role",
                ));
            }
            bound.is_admin = false;
            bound.delegation = Some(scope);
        }
        let identity = &bound;
        let ttl = issuance::ttl(self.ca.cert_ttl(), request.ttl_secs);
        let now = std::time::SystemTime::now();
        let ttl = issuance::limit_to_parent(ttl, caller, identity.delegation.is_some(), now)?;
        let issued = self
            .ca
            .authority()
            .sign_csr_at(&request.csr, identity, ttl, now)
            .map_err(|error| Kind::Database.signing_error(error))?;

        let not_after = issued
            .not_after
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or_default();
        if identity.delegation.is_some() {
            store.issue_delegation(&issued.serial, identity, not_after).await.map_err(|_| {
                tracing::error!(target:"pyle::audit",event="delegation_registration_failed",sub=%identity.sub,"delegation refused");
                HttpError::from_status(StatusCode::SERVICE_UNAVAILABLE,"delegation registry unavailable")
            })?;
        }
        // What the Keycloak synchronization watches from now on.
        self.locks.memberships().record(identity, not_after).await;
        METRICS.certs_issued.inc();
        tracing::info!(
            target: "pyle::audit",
            event = "cert_issued",
            delegated_database = identity.delegation.as_ref().map(|s|s.database.as_str()),
            delegated_role = identity.delegation.as_ref().map(|s|s.role.as_str()),
            workload_source = caller.job.as_ref().map(|j| j.source.as_str()),
            workload_commit = caller.job.as_ref().and_then(|j| j.commit.as_deref()),
            workload_run = caller.job.as_ref().map(|j| j.run.as_str()),
            sub = %identity.sub,
            username = %identity.username,
            device_id=identity.device.as_ref().map(|d|d.id.as_str()),
            serial = %issued.serial,
            not_after,
            client_ip = %client_ip,
            acr = identity.authentication.acr.as_ref().map(|acr| acr.as_str()),
            auth_time = identity.authentication.at,
            "certificate issued"
        );

        Ok((
            StatusCode::OK,
            Json(Issuance::Certificate(CertResponse {
                certificate: issued.pem,
                ca_chain: self.ca.chain_pem().to_owned(),
                serial: issued.serial,
                not_after,
            })),
        ))
    }
}
