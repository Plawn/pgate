# Pyle

Pyle donne accès à PostgreSQL, MySQL 8.0, ClickHouse, Apache Doris et
[SSH](docs/usage/ssh.md) avec le SSO de l'entreprise. Après `pyle login`,
`pyled` délivre un certificat de courte durée et contrôle les accès par
groupe, base et rôle ou par hôte et compte système.

[Configurer MySQL, ClickHouse et Doris, utiliser le SDK et intégrer Hodl](docs/connections/multi-engines.md).

[Migrer depuis pgate](docs/deploy/migration-pyle.md) · [Tester et rejouer une politique](docs/access/policy-review.md) · [Audit préalable PostgreSQL](docs/observability/strict.md) · [Bastion SSH](docs/usage/ssh.md)

## Fonctionnalités

- **Identité et certificats** : [OIDC et SCIM 2.0](docs/identity/oidc-scim.md), realm Keycloak de dev
  ([`docs/identity/keycloak.md`](docs/identity/keycloak.md)), CA interne (`pyled ca init`) et
  certificats courts émis contre un token
  ([`docs/reference/certificates.md`](docs/reference/certificates.md), [`docs/reference/api.md`](docs/reference/api.md)).
- **Port PostgreSQL** en mTLS (échange de clés post-quantique hybride par
  défaut, [`docs/connections/post-quantum.md`](docs/connections/post-quantum.md)),
  relais vers la base cible sous le rôle accordé
  ([`docs/reference/proxy.md`](docs/reference/proxy.md)), par mot de passe, certificat par session
  ([`docs/connections/upstream-cert-auth.md`](docs/connections/upstream-cert-auth.md)) ou jeton IAM RDS
  ([`docs/connections/upstream-rds-iam.md`](docs/connections/upstream-rds-iam.md)).
- **Politique SQL** *groupes → (base, rôle)* avec fichier rechargeable sur `SIGHUP`
  ([`docs/access/policy.md`](docs/access/policy.md)), rôles ouverts sur demande et pour un
  temps ([`docs/access/access-requests.md`](docs/access/access-requests.md)), bases qui
  exigent un login plus fort ou récent ([`docs/access/step-up.md`](docs/access/step-up.md)).
- **Configuration** des [bases et instances](docs/deploy/databases.md) avec
  héritage des rôles et [rotation des mots de passe via Infisical ou HTTP/JSON](docs/deploy/secrets.md).
- **Révocation** : verrou d'identité, coupure des sessions sur toutes les
  instances ([`docs/access/revocation.md`](docs/access/revocation.md)), suivi de Keycloak
  ([`docs/identity/keycloak-sync.md`](docs/identity/keycloak-sync.md),
  [`docs/identity/sync-webhook.md`](docs/identity/sync-webhook.md)).
- **Traces** : piste d'audit, journal des requêtes par base, métriques
  Prometheus, `/healthz` et `/readyz` ([`docs/observability/audit.md`](docs/observability/audit.md)),
  enregistrement des sessions dans un bucket S3
  ([`docs/observability/session-recording.md`](docs/observability/session-recording.md)), limites de débit
  de l'API ([`docs/access/rate-limits.md`](docs/access/rate-limits.md)).
- **CLI `pyle`** : `login / status / logout`, `db ls / connect / env / proxy /
  query / schema`, `run`, `request`, `admin` ([`docs/usage/cli.md`](docs/usage/cli.md)),
  sorties `--json` ([`docs/usage/cli-json.md`](docs/usage/cli-json.md)), fichier
  `.pyle.toml` d'un dépôt ([`docs/usage/project-file.md`](docs/usage/project-file.md)).
- **[Démon local `pyle-agent`](docs/usage/agent.md)** avec autorisations par exécutable, base et rôle.
- **Agents** : `pyle mcp`, serveur MCP en lecture seule
  ([`docs/usage/mcp.md`](docs/usage/mcp.md)), et plugin Claude Code
  ([`docs/usage/claude-code.md`](docs/usage/claude-code.md)).
- **Console web** en lecture seule par défaut pour les administrateurs, servie par
  `pyled` sous `/console` ([`docs/observability/console.md`](docs/observability/console.md)).
- **Exploitation** : plusieurs instances derrière un répartiteur, arrêt sans
  coupure sèche, PROXY protocol, image `pyled`, exemple Docker Swarm
  ([`docs/deploy/deployment.md`](docs/deploy/deployment.md)), tableau de bord Grafana
  ([`deploy/grafana/pyle.json`](deploy/grafana/pyle.json)) et règles d'alertes
  VictoriaMetrics ([`deploy/victoriametrics/alerts.yml`](deploy/victoriametrics/alerts.yml)).

## Organisation

| Crate | Rôle |
|---|---|
| `crates/pyle-common` | Types partagés (identité, noms, erreurs, documents de l'API, lignes d'un enregistrement) |
| `crates/pyle-client` | SDK Rust, profils et tunnels |
| `crates/pyle-policy` | Décisions SQL et SSH sans accès réseau |
| `crates/pyle-audit` | Journal PostgreSQL signé et vérification hors ligne |
| `crates/pyle-testkit` | Serveurs de test OIDC, PostgreSQL, S3 et OpenSSH, relais avec coupures contrôlées |
| `crates/pyle-ca` | CA interne et format des certificats |
| `crates/pyle-proxy` | `pyled`, ports SQL, bastion SSH et API de contrôle (r2e) |
| `crates/pyle-cli` | CLI `pyle` et démon local `pyle-agent` |

À côté des crates : `console/` (la console web, SolidJS, construite avec Bun
et embarquée dans `pyled`), `integrations/claude-code/` (le plugin Claude
Code), `examples/` (projet de démonstration `claude-code/`, exemples
`policy.yaml` et `pyle.toml`), `deploy/` et `tests/e2e/`.

Les choix d'architecture sont dans [`docs/project/adr/`](docs/project/adr/0001-socle-r2e.md).

| Pour | Lire |
|---|---|
| utiliser pyle (installer la CLI, se connecter, DBeaver) | [`docs/usage/user-guide.md`](docs/usage/user-guide.md) |
| développer avec Claude Code (plugin `pyle` : `/plugin install pyle --marketplace Plawn/pgate`) | [`docs/usage/claude-code.md`](docs/usage/claude-code.md) |
| déployer `pyled` (image, répartiteur, plusieurs instances, rotation de la CA) | [`docs/deploy/deployment.md`](docs/deploy/deployment.md) |
| réagir à une panne ou à un incident de sécurité | [`docs/deploy/runbook.md`](docs/deploy/runbook.md) |
| savoir quels clients PostgreSQL sont vérifiés | [`docs/usage/compatibility.md`](docs/usage/compatibility.md) |
| essayer pyle sur son poste | [`docs/deploy/quickstart.md`](docs/deploy/quickstart.md) |
| lancer une application ou un ORM avec un tunnel authentifié (`pyle run`, `.pyle.toml`) | [`docs/usage/cli-run.md`](docs/usage/cli-run.md), [`docs/usage/project-file.md`](docs/usage/project-file.md) |
| brancher un agent en lecture seule (`pyle mcp`) | [`docs/usage/mcp.md`](docs/usage/mcp.md) |
| écrire la politique *groupes → (base, rôle)* | [`docs/access/policy.md`](docs/access/policy.md) |
| ouvrir un rôle sur demande, exiger un login plus fort | [`docs/access/access-requests.md`](docs/access/access-requests.md), [`docs/access/step-up.md`](docs/access/step-up.md) |
| enregistrer et rejouer des sessions | [`docs/observability/session-recording.md`](docs/observability/session-recording.md) |
| voir sessions, verrous, audit et demandes dans un navigateur | [`docs/observability/console.md`](docs/observability/console.md) |
| régler `pyled` | [Configuration](docs/deploy/configuration.md), [variables d'environnement](docs/deploy/environment.md) |
| configurer plusieurs bases sur un serveur | [Bases et instances](docs/deploy/databases.md), [règles multi-bases](docs/access/policy.md#plusieurs-bases) |
| ne plus stocker de mot de passe de base (certificat par session, jeton IAM RDS) | [`docs/connections/upstream-cert-auth.md`](docs/connections/upstream-cert-auth.md), [`docs/connections/upstream-rds-iam.md`](docs/connections/upstream-rds-iam.md) |
| régler l'échange de clés post-quantique sur le port PostgreSQL | [`docs/connections/post-quantum.md`](docs/connections/post-quantum.md) |
| comprendre l'architecture, le modèle de sécurité et la feuille de route | [`docs/project/architecture.md`](docs/project/architecture.md), [`docs/project/security.md`](docs/project/security.md), [`docs/project/roadmap/multi-engines.md`](docs/project/roadmap/multi-engines.md) |

## Lancer en local

Prérequis : Rust (la toolchain est épinglée par `rust-toolchain.toml`), Docker,
OpenSSL et `psql` pour `pyle db connect demo`. [Bun](https://bun.sh) pour construire la console web : sans
`console/dist`, `pyled` se compile quand même et `/console` sert une page
qui dit qu'elle n'a pas été construite ([`docs/observability/console.md`](docs/observability/console.md)).

```sh
./dev/gen-certs.sh        # une fois : certificats TLS de la base cible et de pyled, CA de la base
docker compose up -d      # Keycloak, base cible (TLS), base d'état, MinIO

cd crates/pyle-proxy     # application.yaml est lu depuis le répertoire courant
# une fois : CA des certificats utilisateurs
cargo run -- ca init --cert ../../dev/certs/user-ca.crt --key ../../dev/certs/user-ca.key
cargo run                 # pyled
```

| Service | Adresse | Identifiants de dev |
|---|---|---|
| API de contrôle `pyled` | http://localhost:8080 (routes dans [`docs/reference/api.md`](docs/reference/api.md) ; `/healthz`, `/readyz`, `/metrics` ; console sous `/console/`) | — |
| Port PostgreSQL `pyled` (mTLS, voir [`docs/reference/proxy.md`](docs/reference/proxy.md)) | `localhost:6432` | certificat de `pyle login` |
| Keycloak | http://localhost:8081 | `admin` / `admin` |
| Base cible `demo` (TLS obligatoire) | `localhost:5441` | `demo_ro` / `demo_ro`, `demo_rw` / `demo_rw` |
| Base d'état | `localhost:5442` | `pyle` / `pyle` |
| MinIO (archive des enregistrements) | http://localhost:9002 | voir `docker-compose.yml` |

La CLI (voir [`docs/usage/cli.md`](docs/usage/cli.md)) :

```sh
cargo run -p pyle-cli -- login --server http://localhost:8080   # alice / alice
cargo run -p pyle-cli -- status
cargo run -p pyle-cli -- db ls
cargo run -p pyle-cli -- db connect demo                # psql à travers pyled
cargo run -p pyle-cli -- db proxy demo --port 5433      # tunnel local avec mot de passe temporaire
```

Sans toolchain Rust, `docker compose --profile demo up -d --build` lance
`pyled` depuis son image, configuré par
[`deploy/demo/application-site.yaml`](deploy/demo/application-site.yaml)
(voir [`docs/deploy/quickstart.md`](docs/deploy/quickstart.md)).

### Configuration

`crates/pyle-proxy/application.yaml` fournit les valeurs de développement.
Dans l'image, monter `/etc/pyle/application-site.yaml` pour les bases et
la politique du site. `pyle.databases` et `pyle.instances` peuvent coexister
dans le même fichier. Voir la [configuration de référence](docs/deploy/configuration.md).

## Documentation

`docs/` est un livre [mdbook](https://rust-lang.github.io/mdBook/), dont le
sommaire est [`docs/SUMMARY.md`](docs/SUMMARY.md). Les pages se lisent aussi
telles quelles sur GitHub.

```sh
cargo install mdbook --version 0.5.2 --locked  # même version que la CI
mdbook serve --open       # http://localhost:3000, rechargé à chaque modification
mdbook build              # HTML dans target/book
```

Ajouter chaque nouvelle page à `docs/SUMMARY.md` pour l'inclure dans le livre.
Pour vérifier la référence de la CLI et les exemples de configuration du
dépôt, utiliser les contrôles suivants.

```sh
cargo test --locked -p pyle-cli --bin pyle cli_reference_is_current
python3 scripts/check-config-schema.py  # jsonschema==4.25.1
cargo test --locked -p pyle-proxy --test config_schema --test instances_config --test secrets
```

Après une évolution de la CLI, relancer le premier test avec
`PYLE_UPDATE_REFERENCE=1` pour régénérer [la référence](docs/reference/cli.md).

## Image et versions

```sh
docker build -t pyled .          # l'image de production (distroless, non root)
```

Sa configuration est [`deploy/application.yaml`](deploy/application.yaml) ;
[`deploy/swarm/`](deploy/swarm/stack.yml) en montre un déploiement complet.
Pour publier une version, aligner `Cargo.toml`, `Cargo.lock` et
`integrations/claude-code/.claude-plugin/plugin.json` puis pousser le tag
`v<version>`.

## Développement

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
(cd console && bun install && bun test && bun run build)   # la console web
tests/e2e/run.sh          # pyled, Keycloak et PostgreSQL réels
```

`cargo test` fonctionne sans Docker. Les tests marqués `#[ignore]` ont des
prérequis propres à chaque suite (services locaux, base isolée ou matériel). La suite de bout en bout
est décrite dans [`docs/usage/compatibility.md`](docs/usage/compatibility.md).

La CI (`.github/workflows/ci.yml`) rejoue, sous Linux et macOS, les tests et
la construction de la console puis les trois commandes `cargo`, et construit
les binaires en release. Elle joue ensuite la suite de bout en bout sur
la stack docker-compose, construit la CLI sous Windows et l'image de `pyled`
(poussée sur `ghcr.io` depuis `master` et depuis un tag). Un tag `v*` publie
en plus les binaires de la CLI, leur `SHA256SUMS` et les scripts
d'installation (`.github/workflows/release.yml`). Ce qui est connu et remis à
plus tard est dans [`TECH_DEBT.md`](TECH_DEBT.md).
