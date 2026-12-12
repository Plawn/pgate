# pgate

Proxy d'accès PostgreSQL, ClickHouse et Apache Doris avec SSO Keycloak et certificats clients courts. L'utilisateur se connecte avec `pgate login`, reçoit un
certificat valable quelques heures, puis atteint ses bases à travers `pgated`,
qui applique une politique *groupes Keycloak → (base, rôle)*.

[Configurer ClickHouse et Doris, utiliser le SDK et intégrer Hodl](docs/connections/multi-engines.md).

Ce que le dépôt livre aujourd'hui :

- **Identité et certificats** : realm Keycloak de dev
  ([`docs/identity/keycloak.md`](docs/identity/keycloak.md)), CA interne (`pgated ca init`) et
  certificats courts émis contre un token
  ([`docs/reference/certificates.md`](docs/reference/certificates.md), [`docs/reference/api.md`](docs/reference/api.md)).
- **Port PostgreSQL** en mTLS (échange de clés post-quantique hybride par
  défaut, [`docs/connections/post-quantum.md`](docs/connections/post-quantum.md)),
  relais vers la base cible sous le rôle accordé
  ([`docs/reference/proxy.md`](docs/reference/proxy.md)), par mot de passe, certificat par session
  ([`docs/connections/upstream-cert-auth.md`](docs/connections/upstream-cert-auth.md)) ou jeton IAM RDS
  ([`docs/connections/upstream-rds-iam.md`](docs/connections/upstream-rds-iam.md)).
- **Politique** *groupes → (base, rôle)* rechargée sur `SIGHUP`
  ([`docs/access/policy.md`](docs/access/policy.md)), rôles ouverts sur demande et pour un
  temps ([`docs/access/access-requests.md`](docs/access/access-requests.md)), bases qui
  exigent un login plus fort ou récent ([`docs/access/step-up.md`](docs/access/step-up.md)).
- **Révocation** : verrou d'identité, coupure des sessions sur toutes les
  instances ([`docs/access/revocation.md`](docs/access/revocation.md)), suivi de Keycloak
  ([`docs/identity/keycloak-sync.md`](docs/identity/keycloak-sync.md),
  [`docs/identity/sync-webhook.md`](docs/identity/sync-webhook.md)).
- **Traces** : piste d'audit, journal des requêtes par base, métriques
  Prometheus, `/healthz` et `/readyz` ([`docs/observability/audit.md`](docs/observability/audit.md)),
  enregistrement des sessions dans un bucket S3
  ([`docs/observability/session-recording.md`](docs/observability/session-recording.md)), limites de débit
  de l'API ([`docs/access/rate-limits.md`](docs/access/rate-limits.md)).
- **CLI `pgate`** : `login / status / logout`, `db ls / connect / env / proxy /
  query / schema`, `run`, `request`, `admin` ([`docs/usage/cli.md`](docs/usage/cli.md)),
  sorties `--json` ([`docs/usage/cli-json.md`](docs/usage/cli-json.md)), fichier
  `.pgate.toml` d'un dépôt ([`docs/usage/project-file.md`](docs/usage/project-file.md)).
- **[Démon local `pgate-agent`](docs/usage/agent.md)** avec autorisations par exécutable, base et rôle.
- **Agents** : `pgate mcp`, serveur MCP en lecture seule
  ([`docs/usage/mcp.md`](docs/usage/mcp.md)), et plugin Claude Code
  ([`docs/usage/claude-code.md`](docs/usage/claude-code.md)).
- **Console web** en lecture seule pour les administrateurs, servie par
  `pgated` sous `/console` ([`docs/observability/console.md`](docs/observability/console.md)).
- **Exploitation** : plusieurs instances derrière un répartiteur, arrêt sans
  coupure sèche, PROXY protocol, image `pgated`, exemple Docker Swarm
  ([`docs/deploy/deployment.md`](docs/deploy/deployment.md)), tableau de bord Grafana
  ([`deploy/grafana/pgate.json`](deploy/grafana/pgate.json)) et règles d'alertes
  VictoriaMetrics ([`deploy/victoriametrics/alerts.yml`](deploy/victoriametrics/alerts.yml)).

## Organisation

| Crate | Rôle |
|---|---|
| `crates/pgate-common` | Types partagés (identité, noms, erreurs, documents de l'API, lignes d'un enregistrement) |
| `crates/pgate-ca` | CA interne et format des certificats |
| `crates/pgate-proxy` | `pgated` : port PostgreSQL + API de contrôle (r2e) |
| `crates/pgate-cli` | `pgate` : login, `db`, `run`, `mcp`, `request`, `admin` |

À côté des crates : `console/` (la console web, SolidJS, construite avec Bun
et embarquée dans `pgated`), `integrations/claude-code/` (le plugin Claude
Code), `examples/` (projet de démonstration `claude-code/`, exemples
`policy.yaml` et `pgate.toml`), `deploy/` et `tests/e2e/`.

Les choix d'architecture sont dans [`docs/project/adr/`](docs/project/adr/0001-socle-r2e.md).

| Pour | Lire |
|---|---|
| utiliser pgate (installer la CLI, se connecter, DBeaver) | [`docs/usage/user-guide.md`](docs/usage/user-guide.md) |
| développer avec Claude Code (plugin `pgate` : `/plugin install pgate --marketplace Plawn/pgate`) | [`docs/usage/claude-code.md`](docs/usage/claude-code.md) |
| déployer `pgated` (image, répartiteur, plusieurs instances, rotation de la CA) | [`docs/deploy/deployment.md`](docs/deploy/deployment.md) |
| réagir à une panne ou à un incident de sécurité | [`docs/deploy/runbook.md`](docs/deploy/runbook.md) |
| savoir quels clients PostgreSQL sont vérifiés | [`docs/usage/compatibility.md`](docs/usage/compatibility.md) |
| essayer pgate sur son poste | [`docs/deploy/quickstart.md`](docs/deploy/quickstart.md) |
| lancer une application ou un ORM avec un tunnel authentifié (`pgate run`, `.pgate.toml`) | [`docs/usage/cli-run.md`](docs/usage/cli-run.md), [`docs/usage/project-file.md`](docs/usage/project-file.md) |
| brancher un agent en lecture seule (`pgate mcp`) | [`docs/usage/mcp.md`](docs/usage/mcp.md) |
| écrire la politique *groupes → (base, rôle)* | [`docs/access/policy.md`](docs/access/policy.md) |
| ouvrir un rôle sur demande, exiger un login plus fort | [`docs/access/access-requests.md`](docs/access/access-requests.md), [`docs/access/step-up.md`](docs/access/step-up.md) |
| enregistrer et rejouer des sessions | [`docs/observability/session-recording.md`](docs/observability/session-recording.md) |
| voir sessions, verrous, audit et demandes dans un navigateur | [`docs/observability/console.md`](docs/observability/console.md) |
| régler `pgated` (toutes les clés, toutes les variables) | [`docs/deploy/configuration.md`](docs/deploy/configuration.md) |
| ne plus stocker de mot de passe de base (certificat par session, jeton IAM RDS) | [`docs/connections/upstream-cert-auth.md`](docs/connections/upstream-cert-auth.md), [`docs/connections/upstream-rds-iam.md`](docs/connections/upstream-rds-iam.md) |
| régler l'échange de clés post-quantique sur le port PostgreSQL | [`docs/connections/post-quantum.md`](docs/connections/post-quantum.md) |
| comprendre l'architecture, le modèle de sécurité et la feuille de route | [`docs/project/architecture.md`](docs/project/architecture.md), [`docs/project/security.md`](docs/project/security.md), [`docs/project/roadmap/multi-engines.md`](docs/project/roadmap/multi-engines.md) |

## Lancer en local

Prérequis : Rust (la toolchain est épinglée par `rust-toolchain.toml`), Docker,
OpenSSL. [Bun](https://bun.sh) pour construire la console web : sans
`console/dist`, `pgated` se compile quand même et `/console` sert une page
qui dit qu'elle n'a pas été construite ([`docs/observability/console.md`](docs/observability/console.md)).

```sh
./dev/gen-certs.sh        # une fois : certificats TLS de la base cible et de pgated, CA de la base
docker compose up -d      # Keycloak, base cible (TLS), base d'état, MinIO

cd crates/pgate-proxy     # application.yaml est lu depuis le répertoire courant
# une fois : CA des certificats utilisateurs
cargo run -- ca init --cert ../../dev/certs/user-ca.crt --key ../../dev/certs/user-ca.key
cargo run                 # pgated
```

| Service | Adresse | Identifiants de dev |
|---|---|---|
| API de contrôle `pgated` | http://localhost:8080 (routes dans [`docs/reference/api.md`](docs/reference/api.md) ; `/healthz`, `/readyz`, `/metrics` ; console sous `/console/`) | — |
| Port PostgreSQL `pgated` (mTLS, voir [`docs/reference/proxy.md`](docs/reference/proxy.md)) | `localhost:6432` | certificat de `pgate login` |
| Keycloak | http://localhost:8081 | `admin` / `admin` |
| Base cible `demo` (TLS obligatoire) | `localhost:5441` | `demo_ro` / `demo_ro`, `demo_rw` / `demo_rw` |
| Base d'état | `localhost:5442` | `pgate` / `pgate` |
| MinIO (archive des enregistrements) | http://localhost:9002 | voir `docker-compose.yml` |

La CLI (voir [`docs/usage/cli.md`](docs/usage/cli.md)) :

```sh
cargo run -p pgate-cli -- login --server http://localhost:8080   # alice / alice
cargo run -p pgate-cli -- status
cargo run -p pgate-cli -- db ls
cargo run -p pgate-cli -- db connect demo                # psql à travers pgated
cargo run -p pgate-cli -- db proxy demo --port 5433      # tunnel local avec mot de passe temporaire
```

Sans toolchain Rust, `docker compose --profile demo up -d --build` lance
`pgated` depuis son image, configuré par
[`deploy/demo/application-site.yaml`](deploy/demo/application-site.yaml)
(voir [`docs/deploy/quickstart.md`](docs/deploy/quickstart.md)).

### Configuration

`crates/pgate-proxy/application.yaml` porte les valeurs de développement. Les
valeurs sensibles ou propres à un environnement se surchargent par variable
(`PGATE_*`) : chaque clé et chaque variable est décrite dans
[`docs/deploy/configuration.md`](docs/deploy/configuration.md).

## Documentation

`docs/` est un livre [mdbook](https://rust-lang.github.io/mdBook/), dont le
sommaire est [`docs/SUMMARY.md`](docs/SUMMARY.md). Les pages se lisent aussi
telles quelles sur GitHub.

```sh
cargo install mdbook      # une fois
mdbook serve --open       # http://localhost:3000, rechargé à chaque modification
mdbook build              # HTML dans target/book
```

Une page nouvelle doit être ajoutée à `docs/SUMMARY.md`, sans quoi elle n'est
pas dans le livre.

## Image et versions

```sh
docker build -t pgated .          # l'image de production (distroless, non root)
```

Sa configuration est [`deploy/application.yaml`](deploy/application.yaml) ;
[`deploy/swarm/`](deploy/swarm/stack.yml) en montre un déploiement complet.
Publier une version : accorder `version` dans `Cargo.toml`, puis pousser le
tag `v<version>`.

## Développement

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd console && bun install && bun test && bun run build)   # la console web
tests/e2e/run.sh          # pgated, Keycloak et PostgreSQL réels
```

`cargo test` n'a pas besoin de la stack Docker ; seul
`cargo test -p pgate-proxy -- --ignored` s'appuie dessus (Keycloak, base
cible, base d'état, MinIO), et demande aussi `psql`. La suite de bout en bout
est décrite dans [`docs/usage/compatibility.md`](docs/usage/compatibility.md).

La CI (`.github/workflows/ci.yml`) rejoue, sous Linux et macOS, les tests et
la construction de la console puis les trois commandes `cargo`, et construit
les deux binaires en release. Elle joue ensuite la suite de bout en bout sur
la stack docker-compose, construit la CLI sous Windows et l'image de `pgated`
(poussée sur `ghcr.io` depuis `master` et depuis un tag). Un tag `v*` publie
en plus les binaires de la CLI, leur `SHA256SUMS` et les scripts
d'installation (`.github/workflows/release.yml`). Ce qui est connu et remis à
plus tard est dans [`TECH_DEBT.md`](TECH_DEBT.md).
