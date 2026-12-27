# Référence des commandes Pyle

<!-- Généré par Clap. PYLE_UPDATE_REFERENCE=1 cargo test -p pyle-cli --bin pyle cli_reference_is_current -->

## `pyle`

```text
Database and SSH access through your SSO identity

Usage: pyle [OPTIONS] <COMMAND>

Commands:
  audit           Check a local signed PostgreSQL audit journal
  policy          Review standalone database policy files offline
  explain         Explain roles visible to this login, including requests and step-up requirements
  doctor          Check local settings and pyled availability without logging in
  support-bundle  Write a shareable JSON report without identities, logs or credentials
  agent           Use the separate pyle-agent session without reading a login profile
  login           Log in through Keycloak and obtain a short-lived client certificate
  status          Show the current identity and certificate validity
  logout          Revoke the session and remove the local key, certificate and token
  db              Database access
  ssh             SSH bastion access
  run             Run a command with a tunnel to each of its databases, their URLs in its environment: `pyle run -- npm run dev`
  mcp             Serve the databases to a coding agent, read only, over the Model Context Protocol on stdin and stdout (docs/usage/mcp.md)
  request         Temporary access to a role, on request
  device          List this user's devices or prepare an enrollment
  admin           Locks, open sessions, audit trail (administrator role) and access requests to answer (approvers)
  help            Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help

  -V, --version
          Print version
```

## `pyle audit`

```text
Check a local signed PostgreSQL audit journal

Usage: pyle audit [OPTIONS] <COMMAND>

Commands:
  verify        Verify a complete session with the trusted raw Ed25519 public key (base64)
  check-report  Verify the reviewer signature and recheck the original journal
  help          Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle audit verify`

```text
Verify a complete session with the trusted raw Ed25519 public key (base64)

Usage: pyle audit verify [OPTIONS] --public-key <PUBLIC_KEY> <PATH>

Arguments:
  <PATH>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --public-key <PUBLIC_KEY>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --report <REPORT>
          Write a signed verification report to a new file

      --signing-key-file <SIGNING_KEY_FILE>
          Separate PKCS#8 DER reviewer key

  -h, --help
          Print help
```

## `pyle audit check-report`

```text
Verify the reviewer signature and recheck the original journal

Usage: pyle audit check-report [OPTIONS] --public-key <PUBLIC_KEY> --reviewer-key <REVIEWER_KEY> <PATH> <REPORT>

Arguments:
  <PATH>


  <REPORT>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --public-key <PUBLIC_KEY>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --reviewer-key <REVIEWER_KEY>


  -h, --help
          Print help
```

## `pyle policy`

```text
Review standalone database policy files offline

Usage: pyle policy [OPTIONS] <COMMAND>

Commands:
  who-can   List group grants and requestable roles on one database in a standalone policy
  what-can  List database grants for one group
  diff      Compare standing grants, approval groups and request lifetimes between two files
  review    Flag expired grants without a matching independent review
  test-ssh  Check SSH login, forwarding and request expectations offline
  replay    Review PostgreSQL session opens from an admin audit JSON export without changing access
  test      Check a list of expected decisions against the same rules as the proxy
  help      Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy who-can`

```text
List group grants and requestable roles on one database in a standalone policy

Usage: pyle policy who-can [OPTIONS] <FILE> <DATABASE>

Arguments:
  <FILE>


  <DATABASE>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy what-can`

```text
List database grants for one group

Usage: pyle policy what-can [OPTIONS] <FILE> <GROUP>

Arguments:
  <FILE>


  <GROUP>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy diff`

```text
Compare standing grants, approval groups and request lifetimes between two files

Usage: pyle policy diff [OPTIONS] <BEFORE> <AFTER>

Arguments:
  <BEFORE>


  <AFTER>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --require-review
          Exit unsuccessfully on additions or changes to approval conditions

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy review`

```text
Flag expired grants without a matching independent review

Usage: pyle policy review [OPTIONS] <HISTORY>

Arguments:
  <HISTORY>
          JSON export from pyle --json admin requests --all

Options:
      --ledger <LEDGER>
          YAML ledger of post-expiry reviews

      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy test-ssh`

```text
Check SSH login, forwarding and request expectations offline

Usage: pyle policy test-ssh [OPTIONS] <FILE> <CASES>

Arguments:
  <FILE>


  <CASES>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy replay`

```text
Review PostgreSQL session opens from an admin audit JSON export without changing access

Usage: pyle policy replay [OPTIONS] <FILE> <AUDIT>

Arguments:
  <FILE>


  <AUDIT>


Options:
      --groups <GROUPS>
          Optional YAML map of session IDs to all groups at login

      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle policy test`

```text
Check a list of expected decisions against the same rules as the proxy

Usage: pyle policy test [OPTIONS] <FILE> <CASES>

Arguments:
  <FILE>


  <CASES>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle explain`

```text
Explain roles visible to this login, including requests and step-up requirements

Usage: pyle explain [OPTIONS] <DATABASE>

Arguments:
  <DATABASE>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle doctor`

```text
Check local settings and pyled availability without logging in

Usage: pyle doctor [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --server <SERVER>
          Explicit pyled URL, also useful before the first login

          [env: PYLE_SERVER]

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --offline
          Do not contact pyled

      --agent
          Also require an authorized connection to the local pyle-agent

  -h, --help
          Print help
```

## `pyle support-bundle`

```text
Write a shareable JSON report without identities, logs or credentials

Usage: pyle support-bundle [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --server <SERVER>
          Explicit pyled URL, also useful before the first login

          [env: PYLE_SERVER]

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --offline
          Do not contact pyled

      --agent
          Also require an authorized connection to the local pyle-agent

      --output <OUTPUT>
          New file to create. Without this option, print the report to stdout

  -h, --help
          Print help
```

## `pyle agent`

```text
Use the separate pyle-agent session without reading a login profile

Usage: pyle agent [OPTIONS] <COMMAND>

Commands:
  ls     List this executable's grants
  proxy  Open a private port for a GUI until Ctrl-C
  run    Launch a command with one temporary database URL
  help   Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle agent ls`

```text
List this executable's grants

Usage: pyle agent ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle agent proxy`

```text
Open a private port for a GUI until Ctrl-C

Usage: pyle agent proxy [OPTIONS] --role <ROLE> <DATABASE>

Arguments:
  <DATABASE>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --native


  -h, --help
          Print help
```

## `pyle agent run`

```text
Launch a command with one temporary database URL

Usage: pyle agent run [OPTIONS] --role <ROLE> <DATABASE> -- <COMMAND>...

Arguments:
  <DATABASE>


  <COMMAND>...


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle login`

```text
Log in through Keycloak and obtain a short-lived client certificate

Usage: pyle login [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --server <SERVER>
          URL of the pyle server. Optional once a profile knows it

          [env: PYLE_SERVER]

      --device
          Log in from another device: prints a URL and a code (no local browser needed)

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --no-browser
          Print the login URL instead of opening the browser

      --force
          Go through the identity provider even if the session is still valid

      --step-up <DATABASE>
          Authenticate the way this database asks for: at the level it requires, or again when it wants a recent login

      --timeout <TIMEOUT>
          Seconds to wait for the browser to come back

          [default: 300]

  -h, --help
          Print help
```

## `pyle status`

```text
Show the current identity and certificate validity

Usage: pyle status [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle logout`

```text
Revoke the session and remove the local key, certificate and token

Usage: pyle logout [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle db`

```text
Database access

Usage: pyle db [OPTIONS] <COMMAND>

Commands:
  ls       List the databases and roles you may use
  connect  Open psql or mysql, or a ClickHouse HTTP tunnel
  env      Explicit file profiles only. Print the direct mTLS environment for `eval "$(pyle db env <database>)"`
  proxy    Open a local tunnel for other clients (DBeaver, DataGrip, apps)
  query    Run one SQL statement, read only unless --write, and print its rows
  schema   Tables, views, columns, keys and indexes of a database, by schema
  help     Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle db ls`

```text
List the databases and roles you may use

Usage: pyle db ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle db connect`

```text
Open psql or mysql, or a ClickHouse HTTP tunnel

Usage: pyle db connect [OPTIONS] [DATABASE] [-- <PSQL_ARGS>...]

Arguments:
  [DATABASE]
          Database, or its alias in the project file. Defaults to `PYLE_DATABASE`, then to the default of the project file

  [PSQL_ARGS]...
          Passed to psql or mysql as they are, after `--`

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>
          Database role to use. Defaults to `PYLE_ROLE`, then to the role of the project file; else the server picks it

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle db env`

```text
Explicit file profiles only. Print the direct mTLS environment for `eval "$(pyle db env <database>)"`

Usage: pyle db env [OPTIONS] [DATABASE]

Arguments:
  [DATABASE]
          Database, or its alias in the project file. Defaults to `PYLE_DATABASE`, then to the default of the project file

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>
          Database role to use. Defaults to `PYLE_ROLE`, then to the role of the project file; else the server picks it

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle db proxy`

```text
Open a local tunnel for other clients (DBeaver, DataGrip, apps)

Usage: pyle db proxy [OPTIONS] [DATABASE]

Arguments:
  [DATABASE]
          Database, or its alias in the project file. Defaults to `PYLE_DATABASE`, then to the default of the project file

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>
          Database role to use. Defaults to `PYLE_ROLE`, then to the role of the project file; else the server picks it

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --port <PORT>
          Local port (5433, 8123 or 3306). 0 picks a free port

      --bind <BIND>
          Local address to listen on

          [default: 127.0.0.1]

      --allow-remote
          Allow a non-loopback bind. The client-to-tunnel link has no TLS

      --password-stdout
          Write the temporary password to stdout even when redirected. Use only with a private pipe, never with logs

      --native
          Use the optional ClickHouse Native transport on port 9000 locally

  -h, --help
          Print help
```

## `pyle db query`

```text
Run one SQL statement, read only unless --write, and print its rows

Usage: pyle db query [OPTIONS] [DATABASE] <SQL>

Arguments:
  <SQL>...
          The database, or its alias in the project file, then the statement. Without a database, `PYLE_DATABASE`, then the default of the project file

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>
          Database role to use. Defaults to `PYLE_ROLE`, then to the role of the project file; else your only role, or the one that reads

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --write
          Permit writes. The default uses engine-specific read-only controls

      --timeout <TIMEOUT>
          statement_timeout: 30s, 2m, or seconds

          [default: 30s]

      --limit <LIMIT>
          Rows printed at most; the output says when there were more

          [default: 500]

  -h, --help
          Print help
```

## `pyle db schema`

```text
Tables, views, columns, keys and indexes of a database, by schema

Usage: pyle db schema [OPTIONS] [DATABASE] [TABLE]

Arguments:
  [DATABASE]
          Database, or its alias in the project file. Defaults to `PYLE_DATABASE`, then to the default of the project file

  [TABLE]
          Only this table or view: `name` or `schema.name`

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --role <ROLE>
          Database role to use. Defaults to `PYLE_ROLE`, then to the role of the project file; else your only role, or the one that reads

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle ssh`

```text
SSH bastion access

Usage: pyle ssh [OPTIONS] <COMMAND>

Commands:
  ls       List SSH hosts and OS logins you can connect to
  connect  Open an SSH session (or run a command / port forward) through the bastion
  config   Print an OpenSSH `~/.ssh/config` block for transparent `ssh`, `rsync`, Ansible, or VS Code usage
  help     Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle ssh ls`

```text
List SSH hosts and OS logins you can connect to

Usage: pyle ssh ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle ssh connect`

```text
Open an SSH session (or run a command / port forward) through the bastion

Usage: pyle ssh connect [OPTIONS] <HOST> [-- <COMMAND>...]

Arguments:
  <HOST>
          Target SSH host name (`pyle ssh ls`)

  [COMMAND]...
          Optional remote command to execute instead of an interactive shell

Options:
  -l, --login <LOGIN>
          OS login on the target host (optional when only one login is allowed)

      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -L <SPEC>
          Local TCP port forwarding (`[bind:]port:host:hostport`), repeatable

  -h, --help
          Print help
```

## `pyle ssh config`

```text
Print an OpenSSH `~/.ssh/config` block for transparent `ssh`, `rsync`, Ansible, or VS Code usage

Usage: pyle ssh config [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle run`

```text
Run a command with a tunnel to each of its databases, their URLs in its environment: `pyle run -- npm run dev`

Usage: pyle run [OPTIONS] [DATABASES]... -- <COMMAND>...

Arguments:
  [DATABASES]...
          Aliases of the project file or database names. Without one, the database of PYLE_DATABASE, else every database of the project

  <COMMAND>...
          The command and its arguments, after `--`

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --workload-server <URL>
          Read one short-lived OIDC token from stdin, with no saved login. Pin the control API URL and specify a role for every database

      --delegate
          Obtain a server-scoped certificate for one permanent read-only PostgreSQL role

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --role <ROLE>
          Role to connect as, with one database. Defaults to PYLE_ROLE, then to the role of the project file

      --env <DATABASE=VARIABLE>
          The variable that receives the URL of one database, for this run

      --env-name <VARIABLE>
          The variable that receives the URL, with one database

  -h, --help
          Print help
```

## `pyle mcp`

```text
Serve the databases to a coding agent, read only, over the Model Context Protocol on stdin and stdout (docs/usage/mcp.md)

Usage: pyle mcp [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --project-dir <DIRECTORY>
          Look for the project file from this directory rather than the current one: `${CLAUDE_PROJECT_DIR}` in a Claude Code plugin

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle request`

```text
Temporary access to a role, on request

Usage: pyle request [OPTIONS] <COMMAND>

Commands:
  create  Ask for a role `pyle db ls` lists as on request
  ls      List your requests and where they stand
  help    Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle request create`

```text
Ask for a role `pyle db ls` lists as on request

Usage: pyle request create [OPTIONS] --database <DATABASE> --role <ROLE> --reason <REASON> --ttl <TTL>

Options:
      --database <DATABASE>


      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --role <ROLE>


      --reason <REASON>
          Why; shown to the approvers and kept in the audit trail

      --ttl <TTL>
          For how long, from the approval (30m, 8h…)

  -h, --help
          Print help
```

## `pyle request ls`

```text
List your requests and where they stand

Usage: pyle request ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle device`

```text
List this user's devices or prepare an enrollment

Usage: pyle device [OPTIONS] <COMMAND>

Commands:
  id    Print the local public fingerprint before logging in (Keycloak subject)
  ls    List your enrolled devices
  help  Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle device id`

```text
Print the local public fingerprint before logging in (Keycloak subject)

Usage: pyle device id [OPTIONS] --server <SERVER> --sub <SUB>

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --server <SERVER>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --sub <SUB>


  -h, --help
          Print help
```

## `pyle device ls`

```text
List your enrolled devices

Usage: pyle device ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin`

```text
Locks, open sessions, audit trail (administrator role) and access requests to answer (approvers)

Usage: pyle admin [OPTIONS] <COMMAND>

Commands:
  delegations  List active delegations or revoke one certificate without locking its parent
  devices      List devices, approve enrollment or revoke access
  lock         Lock a user: no certificate, no new session, open sessions closed
  unlock       Remove a lock, named by user name or Keycloak id
  locks        List the locks in force
  sessions     List the open sessions, or close one
  requests     List the access requests waiting for an answer
  approve      Approve an access request, by the id `pyle admin requests` shows
  deny         Refuse an access request
  replay       Read what a recorded session ran, in order, and how each statement ended. With --json, the lines of the recording as they are kept, one JSON object per line
  audit        Read the audit trail: certificates, sessions, refusals, locks
  help         Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin delegations`

```text
List active delegations or revoke one certificate without locking its parent

Usage: pyle admin delegations [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --revoke <SERIAL>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --reason <REASON>


  -h, --help
          Print help
```

## `pyle admin devices`

```text
List devices, approve enrollment or revoke access

Usage: pyle admin devices [OPTIONS] [COMMAND]

Commands:
  ls
  approve  Approve a pending device after verifying its fingerprint
  revoke   Permanently revoke a device and close its active database sessions
  help     Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin devices ls`

```text
Usage: pyle admin devices ls [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin devices approve`

```text
Approve a pending device after verifying its fingerprint

Usage: pyle admin devices approve [OPTIONS] <ID>

Arguments:
  <ID>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --reason <REASON>
          [default: "approved by administrator"]

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin devices revoke`

```text
Permanently revoke a device and close its active database sessions

Usage: pyle admin devices revoke [OPTIONS] --reason <REASON> <ID>

Arguments:
  <ID>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --reason <REASON>


      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin lock`

```text
Lock a user: no certificate, no new session, open sessions closed

Usage: pyle admin lock [OPTIONS] --reason <REASON> <USER>

Arguments:
  <USER>
          User name, as pyle last saw it (or a Keycloak id with --sub)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --reason <REASON>
          Why; shown to the user and kept in the audit trail

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --ttl <TTL>
          Lift the lock by itself after this long (30m, 8h, 7d…)

      --sub
          USER is a Keycloak id (`sub`), for somebody pyle has never seen

  -h, --help
          Print help
```

## `pyle admin unlock`

```text
Remove a lock, named by user name or Keycloak id

Usage: pyle admin unlock [OPTIONS] <USER>

Arguments:
  <USER>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin locks`

```text
List the locks in force

Usage: pyle admin locks [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin sessions`

```text
List the open sessions, or close one

Usage: pyle admin sessions [OPTIONS] [COMMAND]

Commands:
  kill  Close one session, by the id `pyle admin sessions` shows
  help  Print this message or the help of the given subcommand(s)

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin sessions kill`

```text
Close one session, by the id `pyle admin sessions` shows

Usage: pyle admin sessions kill [OPTIONS] <ID>

Arguments:
  <ID>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin requests`

```text
List the access requests waiting for an answer

Usage: pyle admin requests [OPTIONS]

Options:
      --all
          The answered and expired ones too

      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin approve`

```text
Approve an access request, by the id `pyle admin requests` shows

Usage: pyle admin approve [OPTIONS] <ID>

Arguments:
  <ID>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin deny`

```text
Refuse an access request

Usage: pyle admin deny [OPTIONS] <ID>

Arguments:
  <ID>


Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --reason <REASON>
          Why; shown to the requester

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin replay`

```text
Read what a recorded session ran, in order, and how each statement ended. With --json, the lines of the recording as they are kept, one JSON object per line

Usage: pyle admin replay [OPTIONS] --session <SESSION>

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --session <SESSION>
          The session, by the id `pyle admin sessions` and the audit trail show

      --export-cast <FILE>
          Export an SSH session recording as an asciinema v2 `.cast` file

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

  -h, --help
          Print help
```

## `pyle admin audit`

```text
Read the audit trail: certificates, sessions, refusals, locks

Usage: pyle admin audit [OPTIONS]

Options:
      --profile <PROFILE>
          Profile to use (one per server). Defaults to `PYLE_PROFILE`, then to the server of the project file, then to the last login

      --user <USER>
          Events of this user name

      --json
          Output for programs: one JSON document on stdout, errors as JSON on stderr (docs/usage/cli-json.md)

      --sub <SUB>
          Events of this Keycloak id

      --event <EVENT>
          Events of this kind (pg_session_start, cert_issued, pg_query…)

      --database <DATABASE>
          Events about this database

      --session <SESSION>
          Events of one session, by the id `pyle admin sessions` shows

      --since <SINCE>
          How far back to look (30m, 8h, 7d…)

      --limit <LIMIT>
          How many events at most, newest first (100 by default, 1000 at most)

  -h, --help
          Print help
```
