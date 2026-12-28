//! Names that are not interchangeable: a `sub` is not a user name, a database
//! is not a role. Each is its own type, and none can be empty or hold a NUL
//! byte (which neither a token claim nor the PostgreSQL protocol can carry).

use std::borrow::Borrow;
use std::fmt;
use std::ops::Deref;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Why a text is not a name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidName {
    #[error("{0} is empty")]
    Empty(&'static str),
    #[error("{0} holds a NUL byte")]
    Nul(&'static str),
    #[error("expected a full device ID")]
    DeviceId,
    #[error("expected a hexadecimal certificate serial of at most 128 characters")]
    CertificateSerial,
}

macro_rules! name_type {
    ($(#[$doc:meta])* $name:ident, $what:literal $(, $check:expr)?) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, InvalidName> {
                let text = text.into();
                if text.is_empty() {
                    return Err(InvalidName::Empty($what));
                }
                if text.contains('\0') {
                    return Err(InvalidName::Nul($what));
                }
                $(($check)(&text)?;)?
                Ok(Self(text))
            }

            /// For a literal known to be valid (fixtures, tests).
            ///
            /// # Panics
            /// When `text` is not a valid name.
            pub fn of(text: &str) -> Self {
                Self::new(text).unwrap_or_else(|e| panic!("{text:?}: {e}"))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn into_string(self) -> String {
                self.0
            }
        }

        /// As the text it holds: a name in a dump reads like any other string.
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Debug::fmt(&self.0, f)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.pad(&self.0)
            }
        }

        impl Deref for $name {
            type Target = str;
            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl AsRef<str> for $name {
            fn as_ref(&self) -> &str {
                &self.0
            }
        }

        impl Borrow<str> for $name {
            fn borrow(&self) -> &str {
                &self.0
            }
        }

        impl FromStr for $name {
            type Err = InvalidName;
            fn from_str(text: &str) -> Result<Self, InvalidName> {
                Self::new(text)
            }
        }

        impl TryFrom<String> for $name {
            type Error = InvalidName;
            fn try_from(text: String) -> Result<Self, InvalidName> {
                Self::new(text)
            }
        }

        impl TryFrom<&str> for $name {
            type Error = InvalidName;
            fn try_from(text: &str) -> Result<Self, InvalidName> {
                Self::new(text)
            }
        }

        impl From<$name> for String {
            fn from(name: $name) -> String {
                name.0
            }
        }

        impl PartialEq<str> for $name {
            fn eq(&self, other: &str) -> bool {
                self.0 == other
            }
        }

        impl PartialEq<&str> for $name {
            fn eq(&self, other: &&str) -> bool {
                self.0 == *other
            }
        }
    };
}

name_type!(
    /// Keycloak `sub`: stable, never reused. The key for locks and audit.
    Sub,
    "the sub"
);
name_type!(
    /// Keycloak `preferred_username`: for humans, and it can change hands.
    Username,
    "the user name"
);
name_type!(
    /// A Keycloak group, as the `groups` claim names it.
    GroupName,
    "the group name"
);
name_type!(
    /// A database as `pyled` exposes it (a key of `pyle.databases` or
    /// `pyle.instances.<inst>.databases`).
    DatabaseName,
    "the database name"
);
name_type!(
    /// A physical database instance (a key of `pyle.instances`).
    InstanceName,
    "the instance name"
);
name_type!(
    /// A PostgreSQL role of a target database.
    RoleName,
    "the role name"
);
name_type!(
    /// One relayed session, as `pyle admin sessions` lists it.
    SessionId,
    "the session id"
);
name_type!(
    /// One access request, as `pyle request ls` lists it.
    RequestId,
    "the request id"
);
name_type!(
    /// An authentication level, as the `acr` claim of a token names it.
    Acr,
    "the authentication level"
);
name_type!(
    /// An SSH host as `pyled` exposes it (a key of `pyle.ssh.hosts`).
    HostName,
    "the host name"
);
name_type!(
    /// An OS login name on an SSH target (e.g. `ubuntu`, `deploy`).
    OsUser,
    "the OS user name"
);

name_type!(
    /// SHA-256 fingerprint of an enrolled device's Ed25519 public key.
    DeviceId,
    "the device ID",
    |id: &str| match id.strip_prefix("dev_") {
        Some(hex) if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) => Ok(()),
        _ => Err(InvalidName::DeviceId),
    }
);

name_type!(
    /// A certificate serial accepted by the revocation API.
    CertificateSerial,
    "the certificate serial",
    |id: &str| if id.len() <= 128 && id.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(())
    } else {
        Err(InvalidName::CertificateSerial)
    }
);

impl DeviceId {
    pub fn from_digest(digest: [u8; 32]) -> Self {
        use std::fmt::Write;
        let mut id = String::with_capacity(68);
        id.push_str("dev_");
        for byte in digest {
            write!(id, "{byte:02x}").expect("writing to a string");
        }
        Self(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_is_never_empty_and_holds_no_nul() {
        assert_eq!(Sub::new(""), Err(InvalidName::Empty("the sub")));
        assert_eq!(
            RoleName::new("a\0b"),
            Err(InvalidName::Nul("the role name"))
        );
        assert_eq!(DatabaseName::new("app").unwrap(), "app");
    }

    #[test]
    fn only_a_full_canonical_device_fingerprint_is_accepted() {
        let id = DeviceId::from_digest([0xab; 32]);
        assert_eq!(id.as_str(), format!("dev_{}", "ab".repeat(32)));
        assert_eq!(
            serde_json::from_value::<DeviceId>(serde_json::to_value(&id).unwrap()).unwrap(),
            id
        );
        for bad in [
            "abcd",
            &id[..67],
            &id.to_uppercase(),
            &format!("dev_{}", "A".repeat(64)),
            &format!("{id}0"),
        ] {
            assert!(DeviceId::new(bad).is_err());
        }
    }

    #[test]
    fn json_is_the_bare_text_and_is_checked() {
        let name: Username = serde_json::from_str("\"alice\"").unwrap();
        assert_eq!(serde_json::to_string(&name).unwrap(), "\"alice\"");
        assert!(serde_json::from_str::<Username>("\"\"").is_err());
    }
}
