<!-- Copy this block into the CLAUDE.md of a project that reaches its
     databases through pgate, and fill in the names. -->

## Database (pgate)

The databases of this project are reached through pgate, under the identity
of whoever runs the session; `.pgate.toml` names them. There is no password
and no `DATABASE_URL` to put anywhere: never write one into `.env` or a
config file.

- Database: `<database>` (alias `<alias>`), role `<role>` for the app.
- Start the app: `pgate run -- <command that starts the app>`.
- Migrations: `pgate run -- <migration command>`; ask before running them.
- Tests that need the database: `pgate run -- <test command>`.
- Questions about the data: the MCP tools of the `pgate` plugin (`query`,
  `describe_schema`), read only.
- Login expired or step-up asked: ask me to type `! pgate login` (or
  `! pgate login --step-up <database>`); never work around a refusal.
