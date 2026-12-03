use serde::{Deserialize, Serialize};

use crate::names::{GroupName, InvalidName, Sub, Username};

/// The real person behind a session, as asserted by Keycloak.
///
/// It is built from the access token on the control API and from the client
/// certificate on the PostgreSQL port; both must yield the same value for the
/// same user.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Identity {
    /// Keycloak `sub`: stable, never reused. The key for locks and audit.
    pub sub: Sub,
    /// Keycloak `preferred_username`: for humans (logs, `pgate status`).
    pub username: Username,
    /// Keycloak group names as they appear in the `groups` claim (short names,
    /// e.g. `db-app-read`; the realm maps them without their path). Input of
    /// the policy.
    pub groups: Vec<GroupName>,
    /// Holds the `pgate-admin` client role: may run administration commands.
    #[serde(default)]
    pub is_admin: bool,
}

impl Identity {
    pub fn new(sub: Sub, username: Username, groups: impl IntoIterator<Item = GroupName>) -> Self {
        Self {
            sub,
            username,
            groups: groups.into_iter().collect(),
            is_admin: false,
        }
    }

    /// From texts that have not been checked yet (a token, a certificate).
    pub fn parse(
        sub: impl Into<String>,
        username: impl Into<String>,
        groups: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, InvalidName> {
        let groups = groups
            .into_iter()
            .map(GroupName::new)
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self::new(Sub::new(sub)?, Username::new(username)?, groups))
    }

    /// For literals known to be valid (fixtures, tests).
    ///
    /// # Panics
    /// When a text is not a valid name.
    pub fn of(
        sub: &str,
        username: &str,
        groups: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        Self::new(
            Sub::of(sub),
            Username::of(username),
            groups
                .into_iter()
                .map(|group| GroupName::of(group.as_ref())),
        )
    }

    pub fn with_admin(mut self, is_admin: bool) -> Self {
        self.is_admin = is_admin;
        self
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
        let id = Identity::of("s-1", "alice", ["db-app-read"]);
        assert!(id.in_group("db-app-read"));
        assert!(!id.in_group("db-app"));
        assert!(!id.in_group("db-app-read-eu"));
        assert!(!id.is_admin);
    }

    #[test]
    fn json_round_trip() {
        let id = Identity::of("s-1", "alice", ["a", "b"]).with_admin(true);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<Identity>(&json).unwrap(), id);
    }
}
