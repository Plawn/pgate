# pgate

Rust workspace: `crates/pgate-common`, `pgate-ca`, `pgate-proxy` (binary
`pgated`), `pgate-cli` (binary `pgate`). The Bun rules of the parent
directory do not apply here.

## File size

Keep files small enough to be read in one go.

- Source files: aim under 300 lines, never over 400. Before adding to a file
  that is near the limit, split it: a directory module (`foo/mod.rs` that
  only declares and re-exports) with one file per responsibility.
- Tests: one file per theme under `tests/`, shared helpers in
  `tests/common/`, same limit. Do not grow a catch-all test file.
- Shell scripts and docs: same idea. A script over 300 lines gets its
  functions moved to a sourced `lib.sh`; a doc page over 300 lines gets split
  by audience or task.
- A file already over the limit is not to be extended: split it in the same
  change, in a separate commit that moves code without modifying it.

## Names and invalid states

Names are newtypes from `pgate-common` (`names.rs`): `Sub`, `Username`,
`GroupName`, `DatabaseName`, `RoleName`, `SessionId`. Never a bare `String`
for one of these in a struct or a signature.

- Checked where they enter (token, certificate, policy file, request body,
  store row) with `X::new(..)` / `.parse()` / serde; `Identity::parse` for an
  identity. `X::of("..")` and `Identity::of` panic: tests and fixtures only.
- No `From<&str>`, no `Default` on these types or on structs that hold them.
- `pgate-common` stays free of framework dependencies: no sqlx impls. The
  store binds `.as_str()` / `.as_deref()` / `texts(..)` and reads back with
  `name(..)` / `names(..)` (`store.rs`), a bad row being a decoding error.
- Left as text on purpose: the audit trail (`AuditEvent`, `AuditQuery`) and
  the PostgreSQL startup packet.
- A value with several exclusive shapes is an enum, not optional fields
  (`LockTarget`); a quantity that cannot be zero is a `NonZero*`. When the
  HTTP contract must keep its 400 and its message, deserialize a lenient
  body (`LockBody`, `CertBody`) and convert with `TryFrom` in the controller.
- Configuration (`config.rs`, `config/`): what serde can refuse is refused
  when the settings are read, by the field's type: names as keys
  (`databases`, `roles`), `NonZero*` lifetimes, and an optional path, URL or
  secret left empty by a `${VAR:}` placeholder read as `None`
  (`unset::when_empty`), so no code downstream tests for `""` or `0`. What
  depends on two sections is decided once, where the settings become what
  the code uses (`Issuers::passwordless`, for `Target::with_issuers`), and
  the result carries it: `UpstreamAuth::Certificate` holds its CA,
  `UpstreamAuth::Token` its signer.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tests/e2e/run.sh        # real pgated + Keycloak + PostgreSQL, see docs/usage/compatibility.md
```

## Commits

Default branch is `master`. Commit messages: no trailers, no
`Co-Authored-By`, no task ids. Never commit the untracked `todo` file.
