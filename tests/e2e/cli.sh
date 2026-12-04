#!/usr/bin/env bash
# The command line as a script, a command or an agent uses it, for run.sh
# which sources this file: each part is a file and a function, left out when
# E2E_SKIP names it.
# shellcheck shell=bash disable=SC2154

# cli_agent: pgate db query and pgate db schema, and agent_case.
# shellcheck source=tests/e2e/cli-agent.sh
. "$here/cli-agent.sh"
# cli_run: pgate run.
# shellcheck source=tests/e2e/cli-run.sh
. "$here/cli-run.sh"
# mcp: pgate mcp.
# shellcheck source=tests/e2e/mcp.sh
. "$here/mcp.sh"

cli() {
  if ! skipped cli-agent; then say "cli-agent"; cli_agent; fi
  if ! skipped cli-run; then say "cli-run"; cli_run; fi
  if ! skipped mcp; then say "mcp"; mcp; fi
}
