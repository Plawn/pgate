---
name: pgate
description: Reach a PostgreSQL database through pgate, under the identity of the user, with no password. Use when a project has a .pgate.toml, when the user asks about data in a database (count, check, explore a schema), when the app, its tests or its migrations need DATABASE_URL, or when a pgate tool or command refuses (login expired, step-up, access denied, locked).
---

# pgate

pgate gives the user's own access to the team's PostgreSQL databases: they
log in once with the company SSO (`pgate login`) and get a certificate valid
for a few hours. You never see a password, a certificate or a connection URL
that would outlive a command, and you never need one.

A `.pgate.toml` at the root of the repository names the pgated server, the
databases of the project (by alias), their roles and the default one. Read it
to know what the project uses; do not edit it unless asked.

## Pick the right way in

| The task | Use |
|---|---|
| Answer a question about the data, check a row, count, explore | the MCP tool `query` (read only) |
| Know the tables, columns, keys, indexes | the MCP tool `describe_schema` |
| Know which databases and roles the user has, or may ask for | the MCP tool `list_databases` |
| Start the app, run its tests, its migrations, a seed, an ORM CLI | `pgate run -- <command>` in the shell |
| Read from the shell when the MCP tools are not there | `pgate --json db query [database] '<sql>'`, `pgate --json db schema [database] [table]` |

The MCP tools come from the server `pgate` of this plugin (in Claude Code:
`mcp__plugin_pgate_pgate__query` and so on). `database` is a database name
or an alias of `.pgate.toml`; without it, the default database of the
project. Leave `role` out: pgate picks the role of the project, or the one
that reads.

### `query`

- One statement per call. Rows come back as JSON with typed columns;
  `truncated` says there were more than `limit` (100 by default, 1000 at
  most). Prefer `count(*)`, aggregates and a `limit` in the SQL to reading
  rows you do not need.
- Every statement runs in a `READ ONLY` transaction that is rolled back. A
  write is refused, whatever the role. When a write is needed, write the
  statement and give it to the user: they decide, and run it themselves with
  `pgate db query <database> '<sql>' --role <role> --write`.
- Look at the schema first (`describe_schema`, with `table` for one table)
  rather than guessing column names.

### `pgate run`

```sh
pgate run -- npm run dev              # every database of .pgate.toml
pgate run app -- npx prisma migrate dev   # one database, by alias or name
```

It opens a local tunnel per database, gives the command `DATABASE_URL` (and
`<ALIAS>_DATABASE_URL` for the others, plus `PGHOST`, `PGPORT`…; a single
non-default database of `.pgate.toml` keeps its own variable unless
`--env-name DATABASE_URL` is given), and closes
the tunnels when the command ends. The URL holds no password and points to a
port of 127.0.0.1 that exists only while the command runs.

- A server that keeps running (`npm run dev`, `cargo run`) is a long-running
  command: start it in the background, then read its output.
- `pgate run` exits with the code of the command, or with its own code
  before the command starts (see below).
- Migrations and seeds need a role that writes: the role of the project, or
  `--role <role>`. If the policy refuses it, see « Denied ».

## Never

- Never ask for, look for or write a database password, a connection string
  or a `DATABASE_URL` into `.env`, a config file, a commit or a message. The
  app gets its URL from `pgate run`, at run time.
- Never run `pgate login` yourself: it opens a browser for the user and waits
  for them. Ask them.
- Never try to get around a refusal: no other role, no other server, no
  direct connection to the database, no copy of `~/.pgate`. The refusal is
  the policy of the team.
- Never change data or schema (`pgate db query --write`, a migration or a
  seed under `pgate run`) unless the user asked for that change.

## When pgate refuses

A failed MCP tool returns text that ends with `What to do:`; follow it. From
the shell, the exit code says the same thing (`--json` puts `error.code` and
`error.hint` on stderr).

| Exit | `code` | What you do |
|---|---|---|
| 3 | `not_logged_in`, `certificate_expired` | ask the user to type `! pgate login` in the prompt, wait, then call again |
| 6 | `step_up_required` | ask the user to type `! pgate login --step-up <database>`, then call again |
| 4 | `denied`, role given on request | propose `request_access` (database, role, the user's reason, a duration within the limit `list_databases` shows) **once the user agrees**; an approver accepts it, `list_requests` follows it |
| 4 | `denied`, nothing to ask for | stop and tell the user; do not retry |
| 5 | `locked` | stop and tell the user: nothing to try |
| 7 | `unreachable` | tell the user; the same call may work later |
| 2 | `usage` | read the message: which database, one statement at a time… |

`! <command>` typed by the user in the Claude Code prompt runs the command in
the session: the browser opens, and you resume once it is done.

## What is kept

Every session is the user's, in the audit trail of pgate, under the name
`pgate-mcp/claude-code` for the MCP tools, `pgate-cli/run` for `pgate run`,
`pgate-cli/query` and `pgate-cli/schema` for `pgate db query` and
`pgate db schema`, `pgate-cli/proxy` for `pgate db proxy`. Databases may
record every statement. Behave as the user would
with their own access.
