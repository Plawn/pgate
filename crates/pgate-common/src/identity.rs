use serde::{Deserialize, Serialize};

/// The real person behind a session, as asserted by Keycloak.
///
/// It is built from the access token on the control API and from the client
/// certificate on the PostgreSQL port; both must yield the same value for the
/// same user.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Identity {
    /// Keycloak `sub`: stable, never reused. The key for locks and audit.
    pub sub: String,
    /// Keycloak `preferred_username`: for humans (logs, `pgate status`).
    pub username: String,
    /// Keycloak group paths, e.g. `/data/analysts`. Input of the policy.
    pub groups: Vec<String>,
}

impl Identity {
    pub fn new(
        sub: impl Into<String>,
        username: impl Into<String>,
        groups: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            sub: sub.into(),
            username: username.into(),
            groups: groups.into_iter().map(Into::into).collect(),
        }
    }

    pub fn in_group(&self, group: &str) -> bool {
        self.groups.iter().any(|g| g == group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_membership_is_exact() {
        let id = Identity::new("s-1", "alice", ["/data/analysts"]);
        assert!(id.in_group("/data/analysts"));
        assert!(!id.in_group("/data"));
        assert!(!id.in_group("/data/analysts/eu"));
    }

    #[test]
    fn json_round_trip() {
        let id = Identity::new("s-1", "alice", ["/a", "/b"]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<Identity>(&json).unwrap(), id);
    }
}
