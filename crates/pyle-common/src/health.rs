//! Wire contracts for liveness and readiness probes.
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "lowercase")]
pub enum Liveness {
    Ok,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Ok,
    Failed,
    Disabled,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Disabled => "disabled",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub struct Checks {
    pub store: Outcome,
    pub keycloak: Outcome,
}

impl Checks {
    pub fn ready(self) -> bool {
        self.store != Outcome::Failed && self.keycloak == Outcome::Ok
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(try_from = "Wire", into = "Wire")]
pub struct ReadinessResponse {
    pub checks: Checks,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Status {
    Ok,
    Unavailable,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    status: Status,
    checks: Checks,
}

impl From<ReadinessResponse> for Wire {
    fn from(response: ReadinessResponse) -> Self {
        let checks = response.checks;
        let status = if checks.ready() {
            Status::Ok
        } else {
            Status::Unavailable
        };
        Self { checks, status }
    }
}

impl TryFrom<Wire> for ReadinessResponse {
    type Error = &'static str;
    fn try_from(raw: Wire) -> Result<Self, Self::Error> {
        if raw.checks.ready() != (raw.status == Status::Ok) {
            return Err("readiness status contradicts dependency checks");
        }
        Ok(Self { checks: raw.checks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_or_contradictory_probes_are_not_ready() {
        for body in [
            r#"{"status":"ok"}"#,
            r#"{"status":"ok","checks":{"store":"disabled"}}"#,
            r#"{"status":"ok","checks":{"store":"disabled","keycloak":"failed"}}"#,
            r#"{"status":"ok","checks":{"store":"ok","keycloak":"unknown"}}"#,
        ] {
            assert!(serde_json::from_str::<ReadinessResponse>(body).is_err());
        }
    }
}
