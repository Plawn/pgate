//! How a relayed session ends, and what is said and recorded about it.

use super::*;

/// How a relayed session came to its end.
pub(super) enum End {
    Relayed(std::io::Result<()>),
    Shutdown,
    Closed(CloseReason),
    Expired,
    /// The approved request the role was held by reached its end.
    AccessExpired,
    DelegationEnded,
    OperationDenied,
}

/// Resolves when the access a request gave ends; never for a role held by
/// rule.
pub(super) async fn lease_over(request: Option<&Temporary>) {
    match request {
        Some(request) => {
            let left = request.expires_at.saturating_sub(unix_now());
            tokio::time::sleep(Duration::from_secs(left)).await
        }
        None => std::future::pending().await,
    }
}

impl End {
    /// The `reason` of the `pg_session_end` audit event.
    pub(super) fn reason(&self) -> &'static str {
        match self {
            // One side closed; what it had sent before was passed on.
            Self::Relayed(Ok(_)) => "closed",
            Self::Relayed(Err(_)) => "connection_lost",
            Self::Shutdown => "shutdown",
            Self::Closed(CloseReason::Locked { .. }) => "revoked",
            Self::Closed(CloseReason::Killed { .. }) => "killed",
            Self::Closed(CloseReason::MembershipChanged { .. }) => "membership_changed",
            Self::Expired => "certificate_expired",
            Self::DelegationEnded => "delegation_ended",
            Self::OperationDenied => "operation_denied",
            Self::AccessExpired => "access_expired",
        }
    }

    /// What the client is told before the close, as PostgreSQL does for a
    /// terminated backend. Nothing when the session ended by itself.
    pub(super) fn farewell(&self) -> Option<ErrorResponse> {
        match self {
            Self::Relayed(_) => None,
            Self::Shutdown => {
                Some(termination("this pyle instance is shutting down").hint(
                    "Connect again: another instance, or this one once restarted, will answer.",
                ))
            }
            Self::Closed(CloseReason::Locked { reason }) => Some(
                termination("your access was revoked by an administrator")
                    .detail(format!("Reason: {reason}")),
            ),
            Self::Closed(CloseReason::Killed { .. }) => {
                Some(termination("this session was closed by an administrator"))
            }
            Self::Closed(CloseReason::MembershipChanged { groups }) => Some(
                termination("your access to this database was withdrawn")
                    .detail(membership_detail(groups))
                    .hint(LOGIN_HINT),
            ),
            Self::Expired => {
                Some(termination("your pyle certificate has expired").hint(LOGIN_HINT))
            }
            Self::OperationDenied => Some(ErrorResponse::fatal(
                "42501",
                "this operation is not approved",
            )),
            Self::DelegationEnded => Some(termination("delegation no longer available")),
            Self::AccessExpired => Some(
                termination("your temporary access to this database has expired")
                    .hint("`pyle request create` asks for a new one."),
            ),
        }
    }
}
