//! How a relayed session ends, and what is said and recorded about it.

use super::*;

/// How a relayed session came to its end.
pub(super) enum End {
    Relayed(std::io::Result<()>),
    Shutdown,
    Closed(CloseReason),
    Expired,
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
            Self::Closed(CloseReason::Killed) => "killed",
            Self::Closed(CloseReason::MembershipChanged { .. }) => "membership_changed",
            Self::Expired => "certificate_expired",
        }
    }

    /// What the client is told before the close, as PostgreSQL does for a
    /// terminated backend. Nothing when the session ended by itself.
    pub(super) fn farewell(&self) -> Option<ErrorResponse> {
        match self {
            Self::Relayed(_) => None,
            Self::Shutdown => Some(
                termination("this pgate instance is shutting down")
                    .hint("Connect again: another instance, or this one once restarted, will answer."),
            ),
            Self::Closed(CloseReason::Locked { reason }) => Some(
                termination("your access was revoked by an administrator")
                    .detail(format!("Reason: {reason}")),
            ),
            Self::Closed(CloseReason::Killed) => {
                Some(termination("this session was closed by an administrator"))
            }
            Self::Closed(CloseReason::MembershipChanged { groups }) => Some(
                termination("your access to this database was withdrawn")
                    .detail(membership_detail(groups))
                    .hint(LOGIN_HINT),
            ),
            Self::Expired => {
                Some(termination("your pgate certificate has expired").hint(LOGIN_HINT))
            }
        }
    }
}
