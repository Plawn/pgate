<!-- Copy this block into the CLAUDE.md of a project that reaches its
     databases through pyle, and fill in the names. -->

## Database (pyle)

The databases of this project are reached through pyle, under the identity
of whoever runs the session; `.pyle.toml` names them. There is no password
and no `DATABASE_URL` to put anywhere: never write one into `.env` or a
config file.

- Database: `<database>` (alias `<alias>`), role `<role>` for the app.
- Start the app: `pyle run -- <command that starts the app>`.
- Migrations: `pyle run -- <migration command>`; ask before running them.
- Tests that need the database: `pyle run -- <test command>`.
- Questions about the data: the MCP tools of the `pyle` plugin (`query`,
  `describe_schema`), read only.
- Login expired or step-up asked: ask me to type `! pyle login` (or
  `! pyle login --step-up <database>`); never work around a refusal.
