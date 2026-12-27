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
