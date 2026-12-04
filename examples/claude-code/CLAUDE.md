# Example project

A tiny Node app (`server.js`) that shows the number of active users of the
database `demo`.

## Database (pgate)

The databases of this project are reached through pgate, under the identity
of whoever runs the session; `.pgate.toml` names them. There is no password
and no `DATABASE_URL` to put anywhere: never write one into `.env` or a
config file.

- Database: `demo`, role `demo_ro` for the app.
- Install: `npm install`.
- Start the app: `pgate run -- npm start` (it listens on port 3000).
- Questions about the data: the MCP tools of the `pgate` plugin (`query`,
  `describe_schema`), read only.
- Login expired or step-up asked: ask me to type `! pgate login`; never work
  around a refusal.
