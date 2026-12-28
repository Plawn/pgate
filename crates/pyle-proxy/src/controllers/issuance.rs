//! Shared HTTP handling for database and OpenSSH certificates.
use super::access::ensure_unlocked;
use crate::{locks::Locks, metrics::METRICS, security::PyleIdentity};
use pyle_ca::CaError;
use pyle_common::{Identity, identity::Delegation};
use r2e::prelude::*;
use std::num::NonZeroU64;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub(super) enum Kind {
    Database,
    Ssh,
}

impl Kind {
    pub(super) fn check_lock(
        &self,
        locks: &Locks,
        identity: &Identity,
        client_ip: &str,
    ) -> Result<(), HttpError> {
        ensure_unlocked(locks, &identity.sub).map_err(|(reason, refusal)| {
            let event = match self {
                Self::Database => {
                    METRICS.certs_refused.with_label_values(&[reason]).inc();
                    "cert_refused"
                }
                Self::Ssh => "ssh_cert_refused",
            };
            tracing::warn!(
                target: "pyle::audit",
                event, reason,
                sub = %identity.sub,
                username = %identity.username,
                %client_ip,
                "certificate refused"
            );
            refusal
        })
    }

    pub(super) fn signing_error(&self, error: CaError) -> HttpError {
        match error {
            CaError::InvalidCsr(_) | CaError::InvalidRequest(_) => {
                HttpError::bad_request(error.to_string())
            }
            CaError::IdentityTooLarge(_) => HttpError::forbidden(error.to_string()),
            other => {
                let message = match self {
                    Self::Database => "certificate signing failed",
                    Self::Ssh => "SSH certificate signing failed",
                };
                tracing::error!(error = %other, "{message}");
                HttpError::internal(message)
            }
        }
    }
}

pub(super) fn client_ip(trust_forwarded_for: bool, headers: &HeaderMap, peer: PeerAddr) -> String {
    crate::security::client_ip(trust_forwarded_for, headers, peer.0)
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// The client may only shorten the configured lifetime.
pub(super) fn ttl(max: Duration, requested: Option<NonZeroU64>) -> Duration {
    requested.map_or(max, |secs| Duration::from_secs(secs.get()).min(max))
}

/// Delegations and workload credentials must also end with their parent login.
pub(super) fn limit_to_parent(
    ttl: Duration,
    caller: &PyleIdentity,
    delegated: bool,
    now: SystemTime,
) -> Result<Duration, HttpError> {
    let deadline = if delegated {
        caller
            .token_expiry
            .ok_or_else(|| HttpError::forbidden("missing parent expiry"))?
    } else if let Some(job) = &caller.job {
        job.expires
    } else {
        return Ok(ttl);
    };
    let seconds = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| HttpError::forbidden("invalid clock"))?
        .as_secs();
    let remaining = deadline.saturating_sub(seconds);
    if remaining == 0 {
        return Err(HttpError::forbidden("parent login expired"));
    }
    Ok(ttl
        .min(Duration::from_secs(remaining))
        .min(Delegation::MAX_TTL))
}
