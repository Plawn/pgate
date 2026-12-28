//! Device decisions and delegation revocations use the same JSON shape.
//! The route determines which identifier is accepted.
use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecisionBody {
    pub id: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct DecisionRequest<I> {
    pub id: I,
    pub reason: DecisionReason,
}

impl<I: TryFrom<String>> TryFrom<DecisionBody> for DecisionRequest<I> {
    type Error = &'static str;

    fn try_from(body: DecisionBody) -> Result<Self, Self::Error> {
        Ok(Self {
            id: I::try_from(body.id).map_err(|_| "invalid identifier")?,
            reason: body.reason.parse()?,
        })
    }
}

/// A single line limited in bytes. Access requests use a character limit.
#[derive(Clone, Debug, Serialize)]
pub struct DecisionReason(String);

impl DecisionReason {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for DecisionReason {
    type Err = &'static str;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let reason = raw.trim();
        if reason.is_empty() || reason.len() > 500 || reason.chars().any(char::is_control) {
            return Err("expected a single-line reason of 1-500 bytes");
        }
        Ok(Self(reason.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CertificateSerial, DeviceId};

    #[test]
    fn the_route_selects_the_identifier_and_decisions_limit_bytes() {
        let parse = |reason: &str| DecisionBody {
            id: "ab12".into(),
            reason: reason.into(),
        };
        assert!(DecisionRequest::<DeviceId>::try_from(parse("lost")).is_err());
        let revoke = |s: &str| DecisionRequest::<CertificateSerial>::try_from(parse(s));
        assert_eq!(revoke("  lost ").unwrap().reason.as_str(), "lost");
        assert!(revoke(&"é".repeat(250)).is_ok());
        for bad in [" ", "a\nb", &"é".repeat(251)] {
            assert!(revoke(bad).is_err());
        }
    }
}
