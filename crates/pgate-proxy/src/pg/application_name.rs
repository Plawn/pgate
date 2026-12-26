//! The `application_name` a client states in its startup message: what
//! `pgated` keeps of it for the audit trail and the list of sessions.
//!
//! The client chooses it freely. It says what the client claims to be, not
//! what it is: a declaration, never a proof.

use super::protocol::Startup;

/// What PostgreSQL itself keeps of it: `NAMEDATALEN - 1` bytes.
pub const MAX_LEN: usize = 63;

/// The `application_name` of `startup`, made safe to show; `None` when the
/// client stated none, or only an empty one.
pub fn declared(startup: &Startup) -> Option<String> {
    // PostgreSQL applies the last occurrence when duplicate startup parameters
    // are sent; match that semantics so audit logs cannot be spoofed.
    let (_, value) = startup
        .params
        .iter()
        .rfind(|(name, _)| name == "application_name")?;
    sanitize(value)
}

/// Control characters become `?`, then the text is cut to [`MAX_LEN`] bytes
/// on a character boundary. Blank: `None`.
pub fn sanitize(raw: &str) -> Option<String> {
    let mut kept = String::with_capacity(raw.len().min(MAX_LEN));
    for c in raw.chars().map(|c| if c.is_control() { '?' } else { c }) {
        if kept.len() + c.len_utf8() > MAX_LEN {
            break;
        }
        kept.push(c);
    }
    (!kept.trim().is_empty()).then_some(kept)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn startup(params: &[(&str, &str)]) -> Startup {
        Startup {
            protocol: 3 << 16,
            user: "demo_ro".into(),
            database: "demo".into(),
            params: params
                .iter()
                .map(|&(name, value)| (name.into(), value.into()))
                .collect(),
        }
    }

    #[test]
    fn a_plain_name_is_kept_as_is() {
        assert_eq!(sanitize("pgate-mcp/claude-code").as_deref(), Some("pgate-mcp/claude-code"));
        assert_eq!(sanitize("psql").as_deref(), Some("psql"));
        assert_eq!(sanitize("café ☕").as_deref(), Some("café ☕"));
    }

    #[test]
    fn nothing_or_blank_is_none() {
        assert_eq!(sanitize(""), None);
        assert_eq!(sanitize("   "), None);
    }

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(
            sanitize("psql\n\r\t\u{1b}[31m\u{7f}\u{85}").as_deref(),
            Some("psql????[31m??")
        );
        assert_eq!(sanitize("\n\n").as_deref(), Some("??"));
    }

    #[test]
    fn a_long_name_is_cut_on_a_character_boundary() {
        let long = "a".repeat(1000);
        assert_eq!(sanitize(&long).unwrap().len(), MAX_LEN);
        // 62 bytes, then a character of 2 bytes that would end past 63.
        let accented = format!("{}é", "a".repeat(62));
        assert_eq!(sanitize(&accented).unwrap(), "a".repeat(62));
        let emoji = "☕".repeat(30);
        let cut = sanitize(&emoji).unwrap();
        assert_eq!(cut, "☕".repeat(21));
        assert!(cut.len() <= MAX_LEN);
    }

    #[test]
    fn it_is_read_from_the_startup_parameters() {
        let named = startup(&[("options", "-c x=1"), ("application_name", "psql")]);
        assert_eq!(declared(&named).as_deref(), Some("psql"));
        assert_eq!(declared(&startup(&[("options", "-c x=1")])), None);
        assert_eq!(declared(&startup(&[("application_name", "")])), None);
    }
}
