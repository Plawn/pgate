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

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
tests/e2e/run.sh        # real pgated + Keycloak + PostgreSQL, see docs/compatibility.md
```

## Commits

Default branch is `master`. Commit messages: no trailers, no
`Co-Authored-By`, no task ids. Never commit the untracked `todo` file.
