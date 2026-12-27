//! The real `pyle` binary against a stub identity provider and a stub
//! pyled that signs with a real CA. The stub checks what a real provider
//! checks: PKCE, one-time codes, refresh-token rotation and revocation.

mod common;

use std::path::PathBuf;
use std::time::SystemTime;

use pyle_ca::TrustStore;
use serde_json::{Value, json};

use common::closed::ClosedPort;
use common::*;

#[test]
fn browser_login_stores_a_certificate_for_a_local_key() {
    let stub = Stub::start();
    let home = Home::new("login");

    let output = home.login(&stub, &[]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("as alice"), "{stdout}");
    assert!(
        stdout.contains("valid for 7h 59m") || stdout.contains("valid for 8h 00m"),
        "{stdout}"
    );

    // The profile is named after the server.
    let name = format!("127.0.0.1-{}", stub.addr.port());
    let profile = home.profile(&name);
    let gen_dir = home.generation(&name);
    let cert = std::fs::read_to_string(gen_dir.join("cert.pem")).unwrap();
    let key = std::fs::read_to_string(gen_dir.join("key.pem")).unwrap();
    assert_eq!(
        std::fs::read_to_string(gen_dir.join("ca.pem")).unwrap(),
        stub.ca_pem
    );

    // The certificate is signed by the CA, for the key generated locally.
    let verified = TrustStore::from_pems([stub.ca_pem.as_str()])
        .unwrap()
        .verify_pem(&cert, SystemTime::now())
        .unwrap();
    assert_eq!(verified.identity.username, "alice");
    let key = rcgen::KeyPair::from_pem(&key).unwrap();
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert.as_bytes()).unwrap();
    let parsed = pem.parse_x509().unwrap();
    assert_eq!(
        parsed.public_key().subject_public_key.data.as_ref(),
        key.public_key_raw()
    );

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(gen_dir.join("key.pem")), 0o600);
        assert_eq!(mode(gen_dir.join("refresh_token")), 0o600);
        assert_eq!(mode(profile.clone()), 0o700);
        assert_eq!(mode(gen_dir.clone()), 0o700);
    }

    // The refresh token is kept, the access token is not.
    assert_eq!(
        std::fs::read_to_string(gen_dir.join("refresh_token")).unwrap(),
        "refresh-2"
    );
    for file in files_under(&home.0) {
        let content = std::fs::read_to_string(&file).unwrap();
        assert!(!content.contains("access-"), "{}", file.display());
    }

    let status = home.run(&["status"]);
    assert_success(&status);
    let stdout = text(&status.stdout);
    assert!(stdout.contains("User:         alice"), "{stdout}");
    assert!(
        stdout.contains("Groups:       db-app-read, db-app-write"),
        "{stdout}"
    );
    assert!(stdout.contains("Certificate:  valid for "), "{stdout}");
}

#[test]
fn protected_login_replaces_file_keys_and_blocks_direct_export() {
    let stub = Stub::start();
    let home = Home::new("migration");
    assert_success(&home.login(&stub, &[]));
    let name = format!("127.0.0.1-{}", stub.addr.port());
    let old = home.generation(&name);
    assert!(old.join("key.pem").exists());
    let mut child = home
        .pyle(&["login", "--no-browser", "--server", &stub.url()])
        .env("PYLE_KEY_STORE", "memory")
        .spawn()
        .unwrap();
    let (url, stderr) = login_url(&mut child);
    browse(&stub.approve(&url));
    assert_success(&finish(child, stderr));
    assert!(!old.exists());
    assert!(home.generation(&name).join("cert.pem").exists());
    assert!(!files_under(&home.0).iter().any(|p| p.ends_with("key.pem")));
    for mode in ["memory", "file"] {
        let out = home
            .pyle(&["db", "env", "demo"])
            .env("PYLE_KEY_STORE", mode)
            .output()
            .unwrap();
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
        assert!(
            text(&out.stderr).contains("direct mTLS"),
            "{}",
            text(&out.stderr)
        );
    }
}

#[test]
fn a_live_session_renews_the_certificate_without_a_new_login() {
    let stub = Stub::start();
    let home = Home::new("renew");
    assert_success(&home.login(&stub, &[]));
    let name = format!("127.0.0.1-{}", stub.addr.port());
    let first_gen = home.generation(&name);
    let first_key = std::fs::read_to_string(first_gen.join("key.pem")).unwrap();

    // No --server, no browser: the refresh token is enough.
    let renewed = home.run(&["login", "--no-browser"]);
    assert_success(&renewed);
    assert!(text(&renewed.stderr).contains("certificate renewed"));
    assert_eq!(stub.state().certificates, 2);
    let second_gen = home.generation(&name);
    assert_ne!(second_gen, first_gen);
    assert!(
        !first_gen.exists(),
        "previous generation should be cleaned up"
    );
    assert_ne!(
        std::fs::read_to_string(second_gen.join("key.pem")).unwrap(),
        first_key
    );
    // The provider rotated the refresh token; the new one was stored.
    let stored = std::fs::read_to_string(second_gen.join("refresh_token")).unwrap();
    assert!(stub.state().refresh_tokens.contains(&stored), "{stored}");

    // Session ended at the provider: the login goes through the browser again.
    stub.state().refresh_tokens.clear();
    let mut child = home.pyle(&["login", "--no-browser"]).spawn().unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    browse(&stub.approve(&authorize_url));
    assert_success(&finish(child, stderr));
    assert_eq!(stub.state().certificates, 3);
}

#[test]
fn only_the_callback_carrying_our_state_is_accepted() {
    let stub = Stub::start();
    let home = Home::new("state");
    let server = stub.url();
    let mut child = home
        .pyle(&["login", "--no-browser", "--server", &server])
        .spawn()
        .unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    let redirect = stub.approve(&authorize_url);
    let callback = redirect.split('?').next().unwrap();

    // Another page on the machine guessing the port gets nowhere.
    assert!(browse(&format!("{callback}?state=forged&code=stolen")).starts_with("HTTP/1.1 400"));
    assert!(browse(&callback.replace("/callback", "/other")).starts_with("HTTP/1.1 404"));
    // The genuine redirect still completes the login.
    assert!(browse(&redirect).starts_with("HTTP/1.1 200"));
    assert_success(&finish(child, stderr));
}

#[test]
fn a_cancelled_or_abandoned_login_says_so_and_stores_nothing() {
    let stub = Stub::start();
    let home = Home::new("cancel");
    let server = stub.url();

    let mut child = home
        .pyle(&["login", "--no-browser", "--server", &server])
        .spawn()
        .unwrap();
    let (authorize_url, stderr) = login_url(&mut child);
    let redirect = stub.approve(&authorize_url);
    let (callback, query) = redirect.split_once('?').unwrap();
    let state = query.split('&').next().unwrap();
    browse(&format!(
        "{callback}?{state}&error=access_denied&error_description=sentinel-private"
    ));
    let output = finish(child, stderr);
    assert_fails_with(&output, "login cancelled");
    assert!(!text(&output.stderr).contains("sentinel-private"));
    assert!(!text(&output.stdout).contains("sentinel-private"));

    let abandoned = home.run(&[
        "login",
        "--no-browser",
        "--server",
        &server,
        "--timeout",
        "1",
    ]);
    assert_fails_with(&abandoned, "login timed out");

    assert!(!home.0.join("profiles").exists());
    assert_fails_as(&home.run(&["status"]), 3, "not logged in");
}

#[test]
fn device_login_shows_the_code_and_waits_for_approval() {
    let stub = Stub::start();
    let home = Home::new("device");
    let server = stub.url();

    let output = home.run(&["login", "--device", "--server", &server]);
    assert_success(&output);
    let stderr = text(&output.stderr);
    assert!(stderr.contains("WDJB-MJHT"), "{stderr}");
    assert!(stderr.contains("/realms/pyle/device"), "{stderr}");
    assert!(text(&output.stdout).contains("as alice"));

    stub.state().device_denied = true;
    let denied = home.run(&["login", "--device", "--force", "--server", &server]);
    assert_fails_with(&denied, "login cancelled");
}

#[test]
fn logout_revokes_the_session_and_removes_everything() {
    let stub = Stub::start();
    let home = Home::new("logout");
    assert_success(&home.login(&stub, &[]));
    let name = format!("127.0.0.1-{}", stub.addr.port());
    let profile = home.profile(&name);
    let token = std::fs::read_to_string(home.generation(&name).join("refresh_token")).unwrap();

    let output = home.run(&["logout"]);
    assert_success(&output);
    assert_eq!(stub.state().revoked, [token]);
    assert!(!profile.exists());
    assert_fails_as(&home.run(&["status"]), 3, "not logged in");
    assert_fails_as(&home.run(&["logout"]), 3, "not logged in");
}

#[test]
fn profiles_keep_servers_apart() {
    let (first, second) = (Stub::start(), Stub::start());
    let home = Home::new("profiles");
    assert_success(&home.login(&first, &["--profile", "prod"]));
    assert_success(&home.login(&second, &["--profile", "staging"]));

    // The last login is the default; the other one is still there.
    let status = text(&home.run(&["status"]).stdout);
    assert!(status.contains("Profile:      staging"), "{status}");
    assert!(status.contains(&second.url()), "{status}");
    assert!(status.contains("Other profiles: prod"), "{status}");
    let status = text(&home.run(&["status", "--profile", "prod"]).stdout);
    assert!(status.contains(&first.url()), "{status}");

    assert_success(&home.run(&["logout", "--profile", "prod"]));
    assert_eq!(first.state().revoked.len(), 1);
    assert!(second.state().revoked.is_empty());
    assert_success(&home.run(&["status"]));
    assert_fails_with(
        &home.run(&["status", "--profile", "../x"]),
        "invalid profile name",
    );
}

#[test]
fn errors_tell_the_user_what_happened() {
    let stub = Stub::start();
    let home = Home::new("errors");

    // Nothing listens there.
    let closed_port = ClosedPort::new();
    let closed = closed_port.addr;
    let unreachable = home.run(&["login", "--server", &format!("http://{closed}")]);
    assert_fails_as(&unreachable, 7, &format!("cannot reach http://{closed}"));
    assert_fails_with(&home.run(&["login"]), "which server?");
    assert_fails_with(
        &home.run(&["login", "--server", "pyle.example.com"]),
        "invalid server URL",
    );

    // A locked identity: the provider says yes, pyled says no.
    stub.state().locked = true;
    let locked = home.login(&stub, &[]);
    assert_fails_as(
        &locked,
        5,
        "refused to issue a certificate: this identity is locked",
    );
    assert!(!home.0.join("profiles").exists(), "nothing must be stored");

    // An expired certificate.
    stub.state().locked = false;
    assert_success(&home.login(&stub, &[]));
    let path = home
        .profile(&format!("127.0.0.1-{}", stub.addr.port()))
        .join("profile.json");
    let mut profile: Value =
        serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    profile["not_after"] = json!(1_700_000_000u64);
    std::fs::write(&path, profile.to_string()).unwrap();
    let status = home.run(&["status"]);
    assert_fails_as(&status, 3, "your certificate has expired: run `pyle login`");
    assert!(text(&status.stdout).contains("EXPIRED"));
}

#[test]
fn db_ls_lists_what_the_server_grants() {
    let stub = Stub::start();
    let home = Home::new("db-ls");

    // Before any login there is nobody to list for.
    assert_fails_as(&home.run(&["db", "ls"]), 3, "not logged in");

    assert_success(&home.login(&stub, &[]));
    stub.state().databases = json!([
        { "name": "analytics", "roles": ["reader"] },
        { "name": "demo", "roles": ["demo_ro", "demo_rw"] },
    ]);
    let listed = home.run(&["db", "ls"]);
    assert_success(&listed);
    assert_eq!(
        text(&listed.stdout),
        "DATABASE   ROLES\nanalytics  reader\ndemo       demo_ro, demo_rw\n"
    );
    // Asked with a fresh access token: no new certificate, no browser.
    assert_eq!(stub.state().certificates, 1);

    stub.state().databases = json!([]);
    let listed = home.run(&["db", "ls"]);
    assert_success(&listed);
    assert_eq!(text(&listed.stdout), "No database is open to you.\n");

    stub.state().locked = true;
    assert_fails_as(&home.run(&["db", "ls"]), 5, "this identity is locked");

    // Session ended at the provider: say how to get a new one.
    stub.state().refresh_tokens.clear();
    assert_fails_as(&home.run(&["db", "ls"]), 3, "run `pyle login`");
}
