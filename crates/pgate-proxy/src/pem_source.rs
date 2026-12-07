//! PEM values in configuration: either an inline PEM block (starting with
//! `-----BEGIN`, ignoring leading whitespace) or a path to a PEM file.

/// Prefix that identifies an inline PEM block rather than a file path.
const PEM_PREFIX: &str = "-----BEGIN";

/// Returns `true` when `value` carries a PEM block directly instead of a path.
pub fn is_inline(value: &str) -> bool {
    value.trim_start().starts_with(PEM_PREFIX)
}

/// Reads a PEM value from configuration: returns `value` as-is when it is an
/// inline PEM block, otherwise reads the file at `value`.
///
/// Error messages never echo an inline value.
pub fn read(value: &str, what: &str) -> Result<String, String> {
    if is_inline(value) {
        Ok(value.to_owned())
    } else {
        std::fs::read_to_string(value).map_err(|e| format!("{what} {value}: {e}"))
    }
}

/// Safe label for `value` in error messages and debug output: `"inline PEM"`
/// when inline (so a private key is never echoed), otherwise the path itself.
pub fn describe(value: &str) -> &str {
    if is_inline(value) {
        "inline PEM"
    } else {
        value
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";

    #[test]
    fn inline_pem_is_returned_verbatim() {
        assert_eq!(read(SAMPLE_PEM, "server certificate").unwrap(), SAMPLE_PEM);

        let indented = format!("  \n\t{SAMPLE_PEM}");
        assert_eq!(read(&indented, "server private key").unwrap(), indented);
    }

    #[test]
    fn file_path_is_read_from_disk() {
        let path = std::env::temp_dir().join(format!(
            "pgate-pem-source-test-{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, SAMPLE_PEM).unwrap();
        let path_str = path.to_str().unwrap();

        let content = read(path_str, "CA certificate").unwrap();
        assert_eq!(content, SAMPLE_PEM);

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn missing_file_reports_label_and_path() {
        let missing = "/nonexistent/pgate/pem-source-missing.pem";
        let err = read(missing, "CA private key").unwrap_err();
        assert!(err.contains("CA private key"), "{err}");
        assert!(err.contains(missing), "{err}");
    }

    #[test]
    fn describe_hides_inline_pem_and_keeps_paths() {
        assert_eq!(describe(SAMPLE_PEM), "inline PEM");
        assert_eq!(
            describe("\n  -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY-----\n"),
            "inline PEM"
        );
        assert_eq!(
            describe("/run/secrets/pgate_user_ca_key"),
            "/run/secrets/pgate_user_ca_key"
        );
    }
}
