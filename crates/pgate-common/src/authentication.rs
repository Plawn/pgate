//! How and when the person behind a session proved who they are, as the
//! identity provider tells it, and what a database may ask of it.

use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};

use crate::names::Acr;

impl Acr {
    /// The level, when the provider names its levels by numbers (Keycloak
    /// does unless told otherwise): a higher one then satisfies a lower one.
    fn level(&self) -> Option<u64> {
        self.as_str().parse().ok()
    }

    /// Whether having authenticated at `self` answers a demand for
    /// `accepted`: the same value, or a higher level when both are numbers.
    pub fn satisfies(&self, accepted: &Acr) -> bool {
        self == accepted
            || matches!((self.level(), accepted.level()), (Some(have), Some(asked)) if have >= asked)
    }
}

/// What the token said about the authentication, carried by the certificate.
/// Either may be missing: a provider that does not say, or a certificate
/// issued before `pgated` copied them.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Authentication {
    /// The `acr` claim: the level the person authenticated at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<Acr>,
    /// The `auth_time` claim: when they last did, in seconds since the Unix
    /// epoch. Renewing a certificate does not move it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u64>,
}

impl Authentication {
    /// Nothing is known: what a requirement never accepts.
    pub const fn unknown() -> Self {
        Self {
            acr: None,
            at: None,
        }
    }
}

/// What a database asks of the authentication behind a session, beyond a
/// valid certificate. Holds at least one demand.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "StepUpBody", into = "StepUpBody")]
pub struct StepUp {
    acr: Vec<Acr>,
    max_age_secs: Option<NonZeroU64>,
}

/// Why an authentication does not answer a [`StepUp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unmet {
    /// Not at a level the database accepts.
    Acr { presented: Option<Acr> },
    /// Too long ago; `None`: the certificate does not say when.
    Age { age_secs: Option<u64> },
}

impl Unmet {
    /// The `reason` of the audit trail.
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Acr { .. } => "acr",
            Self::Age { .. } => "auth_age",
        }
    }
}

impl StepUp {
    /// `None` when nothing is asked.
    pub fn new(acr: Vec<Acr>, max_age_secs: Option<NonZeroU64>) -> Option<Self> {
        (!acr.is_empty() || max_age_secs.is_some()).then_some(Self { acr, max_age_secs })
    }

    /// The levels accepted; empty: any.
    pub fn acr(&self) -> &[Acr] {
        &self.acr
    }

    /// The oldest authentication accepted, in seconds; `None`: any.
    pub fn max_age_secs(&self) -> Option<NonZeroU64> {
        self.max_age_secs
    }

    /// Whether `authentication` answers, at `now` (seconds since the epoch).
    /// The level is looked at first: it is what a new login must reach.
    pub fn check(&self, authentication: &Authentication, now: u64) -> Result<(), Unmet> {
        let presented = authentication.acr.as_ref();
        let reached = |acr: &Acr| self.acr.iter().any(|accepted| acr.satisfies(accepted));
        if !self.acr.is_empty() && !presented.is_some_and(reached) {
            return Err(Unmet::Acr {
                presented: presented.cloned(),
            });
        }
        if let Some(max) = self.max_age_secs {
            // A clock ahead of ours makes an authentication of this second.
            let age_secs = authentication.at.map(|at| now.saturating_sub(at));
            if age_secs.is_none_or(|age| age > max.get()) {
                return Err(Unmet::Age { age_secs });
            }
        }
        Ok(())
    }
}

/// [`StepUp`] as the API writes it.
#[derive(Serialize, Deserialize)]
struct StepUpBody {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    acr: Vec<Acr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_auth_age_secs: Option<NonZeroU64>,
}

impl TryFrom<StepUpBody> for StepUp {
    type Error = &'static str;
    fn try_from(body: StepUpBody) -> Result<Self, Self::Error> {
        Self::new(body.acr, body.max_auth_age_secs).ok_or("a step-up that asks for nothing")
    }
}

impl From<StepUp> for StepUpBody {
    fn from(step_up: StepUp) -> Self {
        Self {
            acr: step_up.acr,
            max_auth_age_secs: step_up.max_age_secs,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authenticated(acr: Option<&str>, at: Option<u64>) -> Authentication {
        Authentication {
            acr: acr.map(Acr::of),
            at,
        }
    }

    fn asks(acr: &[&str], max_age: Option<u64>) -> StepUp {
        let acr = acr.iter().map(|acr| Acr::of(acr)).collect();
        StepUp::new(acr, max_age.and_then(NonZeroU64::new)).unwrap()
    }

    #[test]
    fn a_level_is_met_by_itself_or_by_a_higher_number() {
        let two = asks(&["2"], None);
        assert_eq!(two.check(&authenticated(Some("2"), None), 0), Ok(()));
        assert_eq!(two.check(&authenticated(Some("3"), None), 0), Ok(()));
        let low = two.check(&authenticated(Some("1"), None), 0);
        assert_eq!(
            low,
            Err(Unmet::Acr {
                presented: Some(Acr::of("1"))
            })
        );
        let unsaid = two.check(&authenticated(None, Some(5)), 5);
        assert_eq!(unsaid, Err(Unmet::Acr { presented: None }));

        // Names have no order: only the ones listed are accepted.
        let named = asks(&["gold", "platinum"], None);
        assert_eq!(
            named.check(&authenticated(Some("platinum"), None), 0),
            Ok(())
        );
        assert!(
            named
                .check(&authenticated(Some("silver"), None), 0)
                .is_err()
        );
        assert!(named.check(&authenticated(Some("9"), None), 0).is_err());
    }

    #[test]
    fn an_authentication_is_recent_up_to_the_age_asked() {
        let recent = asks(&[], Some(300));
        assert_eq!(recent.check(&authenticated(None, Some(1000)), 1300), Ok(()));
        // The clock of the provider a little ahead of ours.
        assert_eq!(recent.check(&authenticated(None, Some(1000)), 990), Ok(()));
        let old = recent.check(&authenticated(None, Some(1000)), 1301);
        assert_eq!(
            old,
            Err(Unmet::Age {
                age_secs: Some(301)
            })
        );
        let unsaid = recent.check(&authenticated(Some("2"), None), 1000);
        assert_eq!(unsaid, Err(Unmet::Age { age_secs: None }));

        // Both asked: the level is what is reported first.
        let both = asks(&["2"], Some(300));
        let unmet = both.check(&authenticated(Some("1"), Some(0)), 1000);
        assert_eq!(unmet.unwrap_err().reason(), "acr");
        let unmet = both.check(&authenticated(Some("2"), Some(0)), 1000);
        assert_eq!(unmet.unwrap_err().reason(), "auth_age");
    }

    #[test]
    fn json_names_what_is_asked_and_refuses_nothing_asked() {
        let step_up = asks(&["2"], Some(900));
        let json = serde_json::to_string(&step_up).unwrap();
        assert_eq!(json, r#"{"acr":["2"],"max_auth_age_secs":900}"#);
        assert_eq!(serde_json::from_str::<StepUp>(&json).unwrap(), step_up);
        assert_eq!(
            serde_json::to_string(&asks(&["2"], None)).unwrap(),
            r#"{"acr":["2"]}"#
        );
        assert!(serde_json::from_str::<StepUp>("{}").is_err());
        assert!(StepUp::new(Vec::new(), None).is_none());
    }
}
