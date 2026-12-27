use std::process::Command;

fn run(args: &[&str]) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_pyle"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"))
        .args(["--json", "policy"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

#[test]
fn examples_and_review_are_offline() {
    assert_eq!(
        run(&["test", "policy.yaml", "policy-tests.yaml"])["passed"],
        3
    );
    let diff = run(&["diff", "policy.yaml", "policy.yaml"]);
    assert_eq!(diff["removed"], serde_json::json!([]));
    assert_eq!(diff["added"], serde_json::json!([]));
    let finance = run(&["what-can", "policy.yaml", "finance"]);
    assert_eq!(finance["rules"][0]["role"], "billing_ro");
    let app = run(&["who-can", "policy.yaml", "app"]);
    assert_eq!(app["rules"].as_array().unwrap().len(), 4);
}

#[test]
fn offline_replay_distinguishes_denial_from_incomplete_history() {
    let path = "../tests/contracts/audit-v1.json";
    let partial = run(&["replay", "policy.yaml", path]);
    assert_eq!(partial["sessions"][0]["outcome"], "allow");
    assert_eq!(partial["sessions"][1]["outcome"], "missing_groups");
    let full = run(&[
        "replay",
        "policy.yaml",
        path,
        "--groups",
        "../tests/contracts/session-groups.yaml",
    ]);
    assert_eq!(full["sessions"][1]["outcome"], "request");
    assert_eq!(full["sessions"][2]["outcome"], "deny");
    assert_eq!(full["sessions"][3]["outcome"], "missing_grant_history");
    assert_eq!(
        full["unobserved_roles"],
        serde_json::json!([["billing", "billing_ro"]])
    );
}

#[test]
fn explicit_role_is_not_the_protocol_default_and_changes_gate_deployment() {
    assert_eq!(
        run(&[
            "test",
            "policy.yaml",
            "../tests/contracts/explicit-role.yaml"
        ])["passed"],
        1
    );
    assert_eq!(
        run(&["test-ssh", "ssh-policy.yaml", "ssh-policy-tests.yaml"])["passed"],
        6
    );
    let out = Command::new(env!("CARGO_BIN_EXE_pyle"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"))
        .args([
            "--json",
            "policy",
            "diff",
            "--require-review",
            "../tests/contracts/no-grants.yaml",
            "policy.yaml",
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(!json["added"].as_array().unwrap().is_empty());
    assert_eq!(
        run(&[
            "diff",
            "--require-review",
            "policy.yaml",
            "../tests/contracts/no-grants.yaml"
        ])["added"],
        serde_json::json!([])
    );
}

#[test]
fn post_expiry_review_is_bound_to_the_grant_and_an_independent_reviewer() {
    let history = "../tests/contracts/requests-v1.json";
    let clean = run(&["review", history, "--ledger", "access-reviews.yaml"]);
    assert_eq!(clean["outstanding"], 0);
    assert_eq!(clean["grants"][0]["status"], "reviewed");
    let out = Command::new(env!("CARGO_BIN_EXE_pyle"))
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples"))
        .args(["--json", "policy", "review", history])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(json["outstanding"], 1);
    assert_eq!(json["grants"][0]["status"], "review_required");
}
