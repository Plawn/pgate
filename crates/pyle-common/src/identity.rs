use serde::{Deserialize, Serialize};

use crate::authentication::Authentication;
use crate::names::{GroupName, InvalidName, Sub, Username};

/// Restriction carried by a version 3 database certificate. Its serial
/// identifies the delegation. The subject remains the parent for revocation.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delegation {
    pub database: crate::DatabaseName,
    pub role: crate::RoleName,
}

impl Delegation {
    pub const MAX_TTL: std::time::Duration = std::time::Duration::from_secs(300);

    pub fn matches(&self, database: &str, role: &str) -> bool {
        self.database == database && self.role == role
    }
}

/// The real person behind a session, as asserted by Keycloak.
///
/// It is built from the access token on the control API and from the client
/// certificate on the PostgreSQL port; both must yield the same value for the
/// same user.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Identity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<Delegation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<crate::devices::DeviceBinding>,
    /// Keycloak `sub`: stable, never reused. The key for locks and audit.
    pub sub: Sub,
    /// Keycloak `preferred_username`: for humans (logs, `pyle status`).
    pub username: Username,
    /// Keycloak group names as they appear in the `groups` claim (short names,
    /// e.g. `db-app-read`; the realm maps them without their path). Input of
    /// the policy.
    pub groups: Vec<GroupName>,
    /// Holds the `pyle-admin` client role: may run administration commands.
    #[serde(default)]
    pub is_admin: bool,
    /// How and when they authenticated, for the databases that ask
    /// (`require_acr`, `max_auth_age_secs`).
    #[serde(default = "Authentication::unknown")]
    pub authentication: Authentication,
}

impl Identity {
    pub fn new(sub: Sub, username: Username, groups: impl IntoIterator<Item = GroupName>) -> Self {
        Self {
            sub,
            username,
            device: None,
            delegation: None,
            groups: groups.into_iter().collect(),
            is_admin: false,
            authentication: Authentication::unknown(),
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

    pub fn with_device(mut self, device: Option<crate::devices::DeviceBinding>) -> Self {
        self.device = device;
        self
    }

    pub fn with_admin(mut self, is_admin: bool) -> Self {
        self.is_admin = is_admin;
        self
    }

    pub fn with_authentication(mut self, authentication: Authentication) -> Self {
        self.authentication = authentication;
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
        let id = Identity::of("s-1", "alice", ["a", "b"])
            .with_admin(true)
            .with_authentication(Authentication {
                acr: Some(crate::Acr::of("2")),
                at: Some(1_796_316_640),
            });
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(serde_json::from_str::<Identity>(&json).unwrap(), id);

        // A profile written before the certificate said how they logged in.
        let old = r#"{"sub":"s-1","username":"alice","groups":[]}"#;
        let old: Identity = serde_json::from_str(old).unwrap();
        assert_eq!(old.authentication, Authentication::unknown());
    }
}
