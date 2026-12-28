//! Reasons supplied by people for access requests, denials and identity locks.
use serde::{Deserialize, Serialize};
use std::{fmt, str::FromStr};

pub const MAX_REASON: usize = 500;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidReason {
    #[error("a reason is required")]
    Empty,
    #[error("the reason is limited to {MAX_REASON} characters")]
    TooLong,
    #[error("the reason holds a NUL byte")]
    Nul,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct Reason(String);

impl Reason {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn into_string(self) -> String {
        self.0
    }
}

impl FromStr for Reason {
    type Err = InvalidReason;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        let text = raw.trim();
        if text.is_empty() {
            return Err(InvalidReason::Empty);
        }
        if text.chars().nth(MAX_REASON).is_some() {
            return Err(InvalidReason::TooLong);
        }
        if text.contains('\0') {
            return Err(InvalidReason::Nul);
        }
        Ok(Self(text.to_owned()))
    }
}

impl TryFrom<String> for Reason {
    type Error = InvalidReason;

    fn try_from(raw: String) -> Result<Self, Self::Error> {
        raw.parse()
    }
}

impl fmt::Display for Reason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reasons_are_trimmed_and_bounded_in_characters() {
        let value: Reason = serde_json::from_str(r#""  incident  ""#).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), r#""incident""#);
        assert!("é".repeat(MAX_REASON).parse::<Reason>().is_ok());
        for invalid in ["  ", "x\0y", &"é".repeat(MAX_REASON + 1)] {
            assert!(invalid.parse::<Reason>().is_err());
            assert!(serde_json::from_value::<Reason>(invalid.into()).is_err());
        }
    }
}
