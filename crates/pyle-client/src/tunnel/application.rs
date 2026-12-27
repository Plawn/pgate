//! The `application_name` the tunnel announces: what pyled keeps on the
//! session, in the audit trail and in `pyle admin sessions`
//! (docs/observability/audit.md). A declaration, not a proof; it says which program of
//! pyle opened the session, and what the client says it is.

use std::fmt;

/// pyled keeps 63 bytes, as PostgreSQL does (`NAMEDATALEN - 1`).
const MAX_LEN: usize = 63;

/// The name of the program of pyle that opens sessions through the tunnel:
/// `pyle-cli/<command>`, or another one a caller gives (`pyle-mcp/<client>`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplicationName(String);

impl ApplicationName {
    /// Printable ASCII without spaces, 1 to 63 bytes: what is put before the
    /// name of a client stays readable and is never cut.
    pub fn new(text: impl Into<String>) -> Result<Self, String> {
        let text = text.into();
        if text.is_empty() || text.len() > MAX_LEN {
            return Err(format!(
                "an application name has 1 to {MAX_LEN} characters: `{text}`"
            ));
        }
        if !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(format!(
                "an application name is printable ASCII without spaces: `{text}`"
            ));
        }
        Ok(Self(text))
    }

    /// `pyle-cli/<command>`, for a command of this CLI.
    pub fn cli(command: &'static str) -> Self {
        Self::new(format!("pyle-cli/{command}")).expect("a command name is a valid name")
    }

    /// What goes in the startup message: ours, then the client's own name
    /// when it gives one, so that both are seen (`pyle-cli/proxy DBeaver`).
    /// pyled cuts the whole to 63 bytes.
    pub fn with_client(&self, client: Option<&str>) -> String {
        match client.map(str::trim) {
            Some(client) if !client.is_empty() => format!("{} {client}", self.0),
            _ => self.0.clone(),
        }
    }
}

impl fmt::Display for ApplicationName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ours_comes_first_and_the_client_is_kept() {
        let proxy = ApplicationName::cli("proxy");
        assert_eq!(proxy.to_string(), "pyle-cli/proxy");
        assert_eq!(proxy.with_client(None), "pyle-cli/proxy");
        assert_eq!(proxy.with_client(Some("  ")), "pyle-cli/proxy");
        assert_eq!(
            proxy.with_client(Some("DBeaver 24.1")),
            "pyle-cli/proxy DBeaver 24.1"
        );
    }

    #[test]
    fn another_program_can_name_itself() {
        let mcp = ApplicationName::new("pyle-mcp/claude").unwrap();
        assert_eq!(mcp.with_client(None), "pyle-mcp/claude");
        assert!(ApplicationName::new("").is_err());
        assert!(ApplicationName::new("with space").is_err());
        assert!(ApplicationName::new("é").is_err());
        assert!(ApplicationName::new("x".repeat(64)).is_err());
    }
}
