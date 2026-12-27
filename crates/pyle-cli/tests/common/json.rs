//! Reading what a command printed with `--json` (docs/usage/cli-json.md).

use std::process::Output;

use serde_json::Value;

use super::{assert_success, text};

/// The one document a command printed on stdout.
#[track_caller]
pub fn document(output: &Output) -> Value {
    assert_success(output);
    serde_json::from_slice(&output.stdout).expect("one JSON document on stdout")
}

/// The error a command printed on stderr, and its exit code.
#[track_caller]
pub fn error(output: &Output) -> (i32, Value) {
    assert!(output.stdout.is_empty(), "{}", text(&output.stdout));
    let error = serde_json::from_slice(&output.stderr).expect("a JSON error on stderr");
    (output.status.code().unwrap(), error)
}
