//! Profile names, which are directory names.

/// Profile names become directory names: keep them boring.
pub fn is_valid_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 100
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// The default profile of a server: its host, plus the port when one is
/// spelled out (`pgate.example.com`, `localhost-8080`).
pub fn profile_name_for(server: &url::Url) -> String {
    let host = server.host_str().unwrap_or("default");
    let name = match server.port() {
        Some(port) => format!("{host}-{port}"),
        None => host.to_owned(),
    };
    let name: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect();
    name.trim_start_matches('.').to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_names_come_from_the_server_url() {
        let name = |url: &str| profile_name_for(&url::Url::parse(url).unwrap());
        assert_eq!(name("https://pgate.example.com"), "pgate.example.com");
        assert_eq!(name("https://PGate.Example.com/"), "pgate.example.com");
        assert_eq!(name("http://localhost:8080"), "localhost-8080");
        assert_eq!(name("http://[::1]:8080"), "---1--8080");
        assert!(is_valid_profile_name(&name("http://[::1]:8080")));
    }

    #[test]
    fn profile_names_cannot_leave_the_profiles_directory() {
        for bad in ["", "..", ".hidden", "a/b", "a\\b", "a b"] {
            assert!(!is_valid_profile_name(bad), "{bad:?}");
        }
        assert!(is_valid_profile_name("prod_eu-1.example"));
    }
}
