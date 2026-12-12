use super::*;

fn startup(protocol: u32, pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut body = protocol.to_be_bytes().to_vec();
    for (name, value) in pairs {
        body.extend(name.bytes());
        body.push(0);
        body.extend(value.bytes());
        body.push(0);
    }
    body.push(0);
    body
}

#[test]
fn user_and_database_are_forced_and_the_rest_is_kept() {
    let body = startup(
        196_608,
        &[
            ("user", "postgres"),
            ("database", "secrets"),
            ("application_name", "DBeaver"),
            ("options", "-c search_path=app"),
        ],
    );
    let proxy = ApplicationName::cli("proxy");
    let rewritten = parse_startup(&body)
        .unwrap()
        .encode_as("demo_ro", "demo", &proxy);

    assert_eq!(
        rewritten[..4],
        (rewritten.len() as u32).to_be_bytes(),
        "length covers the whole message"
    );
    assert_eq!(
        parse_startup(&rewritten[4..]).unwrap(),
        Startup {
            protocol: 196_608,
            parameters: [
                ("user", "demo_ro"),
                ("database", "demo"),
                ("application_name", "pgate-cli/proxy DBeaver"),
                ("options", "-c search_path=app"),
            ]
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .to_vec(),
        }
    );
}

#[test]
fn a_client_that_names_no_database_still_gets_ours_and_our_application() {
    let body = startup(196_610, &[("user", "anyone")]);
    let query = ApplicationName::cli("query");
    let rewritten = parse_startup(&body)
        .unwrap()
        .encode_as("alice", "demo", &query);
    let parsed = parse_startup(&rewritten[4..]).unwrap();
    assert_eq!(parsed.protocol, 196_610, "protocol 3.2 is passed along");
    assert_eq!(
        parsed.parameters,
        [
            ("user".to_owned(), "alice".to_owned()),
            ("database".to_owned(), "demo".to_owned()),
            ("application_name".to_owned(), "pgate-cli/query".to_owned()),
        ]
    );
}

#[test]
fn what_is_not_a_startup_is_refused() {
    // Protocol 2, a truncated pair, a missing terminator.
    assert!(parse_startup(&startup(131_072, &[("user", "a")])).is_none());
    assert!(parse_startup(&[0, 3, 0, 0, b'u', b's', b'e', b'r', 0]).is_none());
    assert!(parse_startup(&[0, 3, 0, 0, b'u', 0, b'a', 0]).is_none());
    assert!(parse_startup(&[0, 3]).is_none());
}

#[test]
fn a_refusal_is_a_fatal_error_response() {
    let message = Refusal::new(INVALID_AUTHORIZATION, "expired").encode();
    assert_eq!(message[0], b'E');
    assert_eq!(message[1..5], ((message.len() - 1) as u32).to_be_bytes());
    assert_eq!(&message[5..], b"SFATAL\0VFATAL\0C28000\0Mexpired\0\0");
}
