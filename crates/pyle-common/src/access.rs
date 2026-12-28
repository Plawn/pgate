//! Access for a time, on request: a user asks for a role the policy lets
//! their group request, somebody else approves, and the role is theirs until
//! the request expires.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::names::{DatabaseName, GroupName, InvalidName, RequestId, RoleName, Sub, Username};

pub use crate::reason::MAX_REASON;
use crate::reason::{InvalidReason, Reason};

/// One request, as `GET /api/v1/requests` and the administration routes
/// return it.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccessRequest {
    pub id: RequestId,
    pub sub: Sub,
    pub username: Username,
    pub database: DatabaseName,
    pub role: RoleName,
    /// The groups of the requester that let them ask for this role.
    pub groups: Vec<GroupName>,
    pub reason: Reason,
    /// How long the access lasts once approved.
    pub ttl_secs: NonZeroU64,
    /// Unix seconds.
    pub requested_at: u64,
    #[serde(flatten)]
    pub state: RequestState,
}

/// Where a request stands. Who decided and until when only exist for the
/// states that have them.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "status", rename_all = "snake_case", try_from = "StateFields")]
pub enum RequestState {
    Pending,
    Approved {
        decided_by: Username,
        decided_at: u64,
        expires_at: u64,
    },
    Denied {
        decided_by: Username,
        decided_at: u64,
        /// Why, when the approver said.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        note: Option<Reason>,
    },
    /// Approved, and past its end.
    Expired {
        decided_by: Username,
        decided_at: u64,
        expires_at: u64,
    },
}

/// Nullable columns shared by the API, CLI exports and store. Explicit
/// nulls in v1 exports count as absent, but incompatible values are errors.
#[derive(Deserialize)]
pub struct StateFields {
    pub status: String,
    pub decided_by: Option<Username>,
    pub decided_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub note: Option<Reason>,
}

impl TryFrom<StateFields> for RequestState {
    type Error = &'static str;

    fn try_from(raw: StateFields) -> Result<Self, Self::Error> {
        match (
            raw.status.as_str(),
            raw.decided_by,
            raw.decided_at,
            raw.expires_at,
            raw.note,
        ) {
            ("pending", None, None, None, None) => Ok(Self::Pending),
            ("denied", Some(decided_by), Some(decided_at), None, note) => Ok(Self::Denied {
                decided_by,
                decided_at,
                note,
            }),
            ("approved", Some(decided_by), Some(decided_at), Some(expires_at), None)
                if expires_at > decided_at =>
            {
                Ok(Self::Approved {
                    decided_by,
                    decided_at,
                    expires_at,
                })
            }
            ("expired", Some(decided_by), Some(decided_at), Some(expires_at), None)
                if expires_at > decided_at =>
            {
                Ok(Self::Expired {
                    decided_by,
                    decided_at,
                    expires_at,
                })
            }
            _ => Err("inconsistent access request status and decision fields"),
        }
    }
}

impl RequestState {
    /// The `status` of the wire format.
    pub fn status(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved { .. } => "approved",
            Self::Denied { .. } => "denied",
            Self::Expired { .. } => "expired",
        }
    }

    /// End of the access, for a request that was approved.
    pub fn expires_at(&self) -> Option<u64> {
        match self {
            Self::Approved { expires_at, .. } | Self::Expired { expires_at, .. } => {
                Some(*expires_at)
            }
            Self::Pending | Self::Denied { .. } => None,
        }
    }
}

/// Answer of the routes that list requests, newest first.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AccessRequestsResponse {
    pub requests: Vec<AccessRequest>,
}

/// A role of [`crate::api::DatabaseAccess`] held until `expires_at`.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TemporaryRole {
    pub role: RoleName,
    /// Unix seconds.
    pub expires_at: u64,
}

/// A role of [`crate::api::DatabaseAccess`] that can be asked for.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RequestableRole {
    pub role: RoleName,
    /// The longest access a request may ask for.
    pub max_ttl_secs: NonZeroU64,
}

/// Body of `POST /api/v1/requests`: what a client builds, and what `pyled`
/// works with once the body it received is checked.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct NewAccessRequest {
    pub database: DatabaseName,
    pub role: RoleName,
    pub reason: Reason,
    pub ttl_secs: NonZeroU64,
}

/// The same body as it arrives, before it is known to make sense.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct AccessRequestBody {
    #[serde(default)]
    pub database: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub ttl_secs: u64,
}

/// Why a received body is not an access request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidAccessRequest {
    #[error(transparent)]
    Reason(#[from] InvalidReason),
    #[error("ttl_secs must be greater than 0")]
    Ttl,
    #[error(transparent)]
    Name(#[from] InvalidName),
}

impl TryFrom<AccessRequestBody> for NewAccessRequest {
    type Error = InvalidAccessRequest;

    fn try_from(body: AccessRequestBody) -> Result<Self, Self::Error> {
        Ok(Self {
            database: DatabaseName::new(body.database.trim())?,
            role: RoleName::new(body.role.trim())?,
            reason: body.reason.parse()?,
            ttl_secs: NonZeroU64::new(body.ttl_secs).ok_or(InvalidAccessRequest::Ttl)?,
        })
    }
}

/// Body of `POST /api/v1/admin/requests/{id}/deny`; `{}` gives no reason.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DenyBody {
    /// Why, for the requester.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(json: &str) -> Result<NewAccessRequest, InvalidAccessRequest> {
        let body: AccessRequestBody = serde_json::from_str(json).expect("a body");
        body.try_into()
    }

    #[test]
    fn a_request_says_what_for_how_long_and_why() {
        let request = NewAccessRequest {
            database: DatabaseName::of("demo"),
            role: RoleName::of("demo_rw"),
            reason: "incident 42".parse().unwrap(),
            ttl_secs: NonZeroU64::new(3600).unwrap(),
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(parsed(&json), Ok(request));
        for (json, error) in [
            (
                r#"{"database":"demo","role":"demo_rw","reason":" ","ttl_secs":60}"#,
                InvalidAccessRequest::Reason(InvalidReason::Empty),
            ),
            (
                r#"{"database":"demo","role":"demo_rw","reason":"x"}"#,
                InvalidAccessRequest::Ttl,
            ),
            (
                r#"{"role":"demo_rw","reason":"x","ttl_secs":60}"#,
                InvalidAccessRequest::Name(InvalidName::Empty("the database name")),
            ),
        ] {
            assert_eq!(parsed(json), Err(error), "{json}");
        }
    }

    #[test]
    fn contradictory_decisions_are_not_silently_discarded() {
        for invalid in [
            r#"{"status":"pending","decided_by":"alice"}"#,
            r#"{"status":"denied","decided_by":"alice","decided_at":1,"expires_at":2}"#,
            r#"{"status":"approved","decided_by":"alice","decided_at":2,"expires_at":1}"#,
            r#"{"status":"expired","decided_by":"alice","decided_at":1,"expires_at":2,"note":"no"}"#,
        ] {
            assert!(
                serde_json::from_str::<RequestState>(invalid).is_err(),
                "{invalid}"
            );
        }
    }

    #[test]
    fn the_state_of_a_request_is_one_status_with_its_fields() {
        let request = AccessRequest {
            id: RequestId::of("r1"),
            sub: Sub::of("sub-alice"),
            username: Username::of("alice"),
            database: DatabaseName::of("demo"),
            role: RoleName::of("demo_rw"),
            groups: vec![GroupName::of("dev")],
            reason: "incident 42".parse().unwrap(),
            ttl_secs: NonZeroU64::new(3600).unwrap(),
            requested_at: 10,
            state: RequestState::Approved {
                decided_by: Username::of("bob"),
                decided_at: 20,
                expires_at: 3620,
            },
        };
        let json = serde_json::to_value(&request).unwrap();
        assert_eq!(json["status"], "approved");
        assert_eq!(json["expires_at"], 3620);
        assert_eq!(
            serde_json::from_value::<AccessRequest>(json).unwrap(),
            request
        );

        let pending: AccessRequest = serde_json::from_str(
            r#"{"id":"r2","sub":"s","username":"u","database":"d","role":"r","groups":[],
                "reason":"x","ttl_secs":60,"requested_at":1,"status":"pending"}"#,
        )
        .unwrap();
        assert_eq!(pending.state, RequestState::Pending);
        assert_eq!(pending.state.expires_at(), None);
    }
}
