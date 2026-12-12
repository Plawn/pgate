//! `pgate admin …` against a stand-in for pgated and Keycloak.

mod common;

use common::*;
use serde_json::json;

fn admin(name: &str) -> (Stub, Home) {
    let stub = Stub::start();
    let home = Home::new(name);
    assert_success(&home.login(&stub, &[]));
    stub.state().admin = true;
    (stub, home)
}

#[test]
fn device_commands_keep_personal_and_admin_inventories_separate() {
    let (stub, home) = admin("admin-devices");
    let mine = home.run(&["device", "ls", "--json"]);
    assert_success(&mine);
    let list: serde_json::Value = serde_json::from_slice(&mine.stdout).unwrap();
    assert_eq!(list["enabled"], true);
    let all = home.run(&["admin", "devices"]);
    assert_success(&all);
    assert_eq!(text(&all.stdout), "Device management is disabled.\n");
    let id = format!("dev_{}", "a".repeat(64));
    let approve = home.run(&["admin", "devices", "approve", &id, "--json"]);
    assert_success(&approve);
    let reply: serde_json::Value = serde_json::from_slice(&approve.stdout).unwrap();
    assert_eq!(reply["status"], "approved");
    assert_eq!(reply["id"], id);
    assert!(
        !home
            .run(&["admin", "devices", "revoke", &id])
            .status
            .success()
    );
    let revoke = home.run(&["admin", "devices", "revoke", &id, "--reason", "lost"]);
    assert_success(&revoke);
    assert_eq!(text(&revoke.stdout), format!("{id} revoked\n"));
    stub.state().admin = false;
    assert!(!home.run(&["admin", "devices", "ls"]).status.success());
    assert_success(&home.run(&["device", "ls"]));
}

#[test]
fn lock_then_list_then_unlock() {
    let (stub, home) = admin("admin-lock");
    let output = home.run(&["admin", "locks"]);
    assert_success(&output);
    assert_eq!(text(&output.stdout), "Nobody is locked.\n");

    let output = home.run(&["admin", "lock", "bob", "--reason", "stolen laptop"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    assert!(stdout.contains("bob is locked: no certificate"), "{stdout}");
    assert!(stdout.contains("2 open sessions closed."), "{stdout}");
    assert_eq!(
        stub.state().lock_requests,
        [json!({ "user": "bob", "reason": "stolen laptop" })]
    );

    // By Keycloak id, for a while only.
    let output = home.run(&[
        "admin",
        "lock",
        "0b5c-77",
        "--sub",
        "--reason",
        "contract ended",
        "--ttl",
        "8h",
    ]);
    assert_success(&output);
    assert!(text(&output.stdout).contains("0b5c-77 is locked for "));
    assert_eq!(
        stub.state().lock_requests[1],
        json!({ "sub": "0b5c-77", "reason": "contract ended", "ttl_secs": 28_800 })
    );

    let output = home.run(&["admin", "locks"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{stdout}");
    assert!(lines[0].starts_with("USER"), "{stdout}");
    assert!(lines[1].starts_with("bob "), "{stdout}");
    assert!(lines[1].ends_with("carol  stolen laptop"), "{stdout}");
    assert!(lines[1].contains("never"), "{stdout}");
    assert!(lines[2].starts_with("-  "), "{stdout}");
    assert!(lines[2].contains("0b5c-77"), "{stdout}");

    let output = home.run(&["admin", "unlock", "bob"]);
    assert_success(&output);
    assert_eq!(text(&output.stdout), "bob is unlocked.\n");
    assert_fails_with(
        &home.run(&["admin", "unlock", "bob"]),
        "\"bob\" is not locked",
    );
    assert_eq!(stub.state().locks.len(), 1);
}

#[test]
fn refusals_say_why() {
    let (stub, home) = admin("admin-refusals");
    assert_fails_with(
        &home.run(&["admin", "lock", "ghost", "--reason", "x"]),
        "cannot lock ghost: pgate has never seen a user named \"ghost\"",
    );
    // A name is one path segment, whatever it holds.
    assert_fails_with(
        &home.run(&["admin", "unlock", "jo/e doe"]),
        "\"jo/e doe\" is not locked",
    );
    let output = home.run(&["admin", "lock", "bob", "--reason", "x", "--ttl", "soon"]);
    assert!(!output.status.success());
    assert!(
        text(&output.stderr).contains("expected a duration such as 30m, 8h or 7d"),
        "{}",
        text(&output.stderr)
    );
    // A reason is not optional.
    assert!(!home.run(&["admin", "lock", "bob"]).status.success());
    assert!(stub.state().lock_requests.len() == 1);

    stub.state().admin = false;
    for command in [
        &["admin", "locks"][..],
        &["admin", "sessions"],
        &["admin", "lock", "bob", "--reason", "x"],
        &["admin", "unlock", "bob"],
        &["admin", "sessions", "kill", "abc"],
    ] {
        assert_fails_as(
            &home.run(command),
            4,
            "this needs the pgate administrator role",
        );
    }

    let nobody = Home::new("admin-nobody");
    assert_fails_as(&nobody.run(&["admin", "locks"]), 3, "pgate login");
}

#[test]
fn sessions_are_listed_and_closed() {
    let (stub, home) = admin("admin-sessions");
    let output = home.run(&["admin", "sessions"]);
    assert_success(&output);
    assert_eq!(text(&output.stdout), "No session is open.\n");

    stub.state().sessions = vec![json!({
        "id": "a1b2c3d4e5f6",
        "sub": "sub-bob",
        "username": "bob",
        "database": "demo",
        "role": "demo_rw",
        "client_addr": "10.0.0.7:51234",
        "started_at": 1_000,
        "expires_at": u64::MAX / 2,
        "instance": "9f8e7d6c",
    })];
    let output = home.run(&["admin", "sessions"]);
    assert_success(&output);
    let stdout = text(&output.stdout);
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(lines[0].starts_with("SESSION"), "{stdout}");
    assert!(
        lines[1].starts_with("a1b2c3d4e5f6  bob   demo      demo_rw  10.0.0.7:51234"),
        "{stdout}"
    );
    assert!(lines[1].ends_with("9f8e7d6c"), "{stdout}");

    let output = home.run(&["admin", "sessions", "kill", "a1b2c3d4e5f6"]);
    assert_success(&output);
    assert_eq!(
        text(&output.stdout),
        "Session a1b2c3d4e5f6 closed (bob on demo as demo_rw).\n"
    );
    assert_fails_with(
        &home.run(&["admin", "sessions", "kill", "a1b2c3d4e5f6"]),
        "no open session \"a1b2c3d4e5f6\"",
    );
}
