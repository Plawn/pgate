//! The request to lock an identity. There is exactly one way to name who:
//! a user name or a Keycloak `sub`, never both and never neither.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::names::{InvalidName, Sub, Username};

/// Who a lock is put on.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum LockTarget {
    /// User name, for an identity pyle has already seen.
    User(Username),
    /// Keycloak `sub`: works for anybody, seen or not.
    Sub(Sub),
}

impl fmt::Display for LockTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::User(user) => user.fmt(f),
            Self::Sub(sub) => sub.fmt(f),
        }
    }
}

/// Body of `POST /api/v1/admin/locks`: `{"user": …}` or `{"sub": …}`, with
/// a reason. What a client builds, and what `pyled` works with once the
/// body it received is checked.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct LockRequest {
    #[serde(flatten)]
    pub target: LockTarget,
    pub reason: crate::Reason,
    /// Lifetime of the lock; absent: until unlocked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl_secs: Option<NonZeroU64>,
}

/// The same body as it arrives, before it is known to make sense.
#[derive(Deserialize, Clone, Debug, Default)]
pub struct LockBody {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub sub: Option<String>,
    pub reason: String,
    #[serde(default)]
    pub ttl_secs: Option<u64>,
}

/// Why a received body is not a lock request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidLockRequest {
    #[error("give either `user` or `sub`")]
    Target,
    #[error(transparent)]
    Reason(#[from] crate::reason::InvalidReason),
    #[error("ttl_secs must be greater than 0")]
    Ttl,
    #[error(transparent)]
    Name(#[from] InvalidName),
}

impl TryFrom<LockBody> for LockRequest {
    type Error = InvalidLockRequest;

    fn try_from(body: LockBody) -> Result<Self, Self::Error> {
        // A blank field is a field left out.
        let given = |value: &Option<String>| {
            let value = value.as_deref().map(str::trim)?;
            (!value.is_empty()).then(|| value.to_owned())
        };
        let target = match (given(&body.user), given(&body.sub)) {
            (Some(user), None) => LockTarget::User(Username::new(user)?),
            (None, Some(sub)) => LockTarget::Sub(Sub::new(sub)?),
            _ => return Err(InvalidLockRequest::Target),
        };
        let ttl_secs = match body.ttl_secs {
            None => None,
            Some(ttl) => Some(NonZeroU64::new(ttl).ok_or(InvalidLockRequest::Ttl)?),
        };
        Ok(Self {
            target,
            reason: body.reason.parse()?,
            ttl_secs,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(json: &str) -> Result<LockRequest, InvalidLockRequest> {
        let body: LockBody = serde_json::from_str(json).expect("a body");
        body.try_into()
    }

    #[test]
    fn a_request_names_the_identity_one_way() {
        let request = LockRequest {
            target: LockTarget::User(Username::of("bob")),
            reason: "stolen laptop".parse().unwrap(),
            ttl_secs: NonZeroU64::new(3600),
        };
        let json = serde_json::to_string(&request).unwrap();
        assert_eq!(
            json,
            r#"{"user":"bob","reason":"stolen laptop","ttl_secs":3600}"#
        );
        assert_eq!(parsed(&json), Ok(request));
        assert_eq!(
            parsed(r#"{"sub":" sub-bob ","reason":"gone"}"#).map(|request| request.target),
            Ok(LockTarget::Sub(Sub::of("sub-bob")))
        );
    }

    #[test]
    fn a_body_that_makes_no_sense_is_not_a_request() {
        for (json, error) in [
            (
                r#"{"user":"bob","reason":"  "}"#,
                InvalidLockRequest::Reason(crate::reason::InvalidReason::Empty),
            ),
            (r#"{"reason":"x"}"#, InvalidLockRequest::Target),
            (r#"{"user":"  ","reason":"x"}"#, InvalidLockRequest::Target),
            (
                r#"{"user":"bob","sub":"sub-bob","reason":"x"}"#,
                InvalidLockRequest::Target,
            ),
            (
                r#"{"user":"bob","reason":"x","ttl_secs":0}"#,
                InvalidLockRequest::Ttl,
            ),
        ] {
            assert_eq!(parsed(json), Err(error), "{json}");
        }
    }
}
