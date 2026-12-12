//! `pgate db env`.

use pgate_common::{DatabaseName, RoleName};

use super::access::access;
use crate::error::Result;

/// `pgate db env`: the same connection as shell `export` lines, for
/// `eval "$(pgate db env <database>)"`.
pub fn env(profile: Option<String>, database: DatabaseName, role: Option<RoleName>) -> Result<()> {
    let access = access(profile, database, role)?;
    access.profile.key_store.require_direct()?;
    let mut lines = String::new();
    for (name, value) in access.environment() {
        lines.push_str(&format!("export {name}={}\n", shell_quote(&value)));
    }
    print!("{lines}");
    Ok(())
}

/// `value` as one word of a POSIX shell.
fn shell_quote(value: &str) -> String {
    let plain = |c: char| c.is_ascii_alphanumeric() || "_-./:@%+,=".contains(c);
    if !value.is_empty() && value.chars().all(plain) {
        value.to_owned()
    } else {
        format!("'{}'", value.replace('\'', r"'\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_quoted_for_the_shell_only_when_needed() {
        assert_eq!(shell_quote("verify-full"), "verify-full");
        assert_eq!(
            shell_quote("/home/al/.pgate/key.pem"),
            "/home/al/.pgate/key.pem"
        );
        assert_eq!(shell_quote("my db"), "'my db'");
        assert_eq!(shell_quote("it's"), r"'it'\''s'");
        assert_eq!(shell_quote("$(rm -rf ~)"), "'$(rm -rf ~)'");
        assert_eq!(shell_quote(""), "''");
    }
}
