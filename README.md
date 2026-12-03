# pgate

Proxy d'accès PostgreSQL avec SSO Keycloak et certificats clients courts, à la
manière de Teleport. L'utilisateur se connecte avec `pgate login`, reçoit un
certificat valable quelques heures, puis atteint ses bases à travers `pgated`,
qui applique une politique *groupes Keycloak → (base, rôle PostgreSQL)*.

> État : socle et realm Keycloak de dev (voir [`docs/keycloak.md`](docs/keycloak.md)), CA interne et format des certificats (voir [`docs/certificates.md`](docs/certificates.md) ; `pgated ca init`), émission de certificats contre un token Keycloak (voir [`docs/api.md`](docs/api.md)). `pgate login / status / logout` (voir [`docs/cli.md`](docs/cli.md)). Port PostgreSQL en mTLS avec identité tirée du certificat puis relais vers la base cible sous le rôle accordé (voir [`docs/proxy.md`](docs/proxy.md)). Politique *groupes → (base, rôle)* rechargeable sur SIGHUP, `GET /api/v1/databases` et `pgate db ls`. `pgate db connect` (psql), `pgate db env` (variables `PG*`) et `pgate db proxy` (tunnel local pour DBeaver, DataGrip, applications). Révocation : verrou d'identité, coupure des sessions ouvertes sur toutes les instances, `pgate admin lock / unlock / locks / sessions` (voir [`docs/revocation.md`](docs/revocation.md)). Suivi de Keycloak : compte désactivé verrouillé, groupe quitté retiré, sans attendre l'expiration du certificat (voir [`docs/keycloak-sync.md`](docs/keycloak-sync.md)). Plusieurs instances derrière un répartiteur : arrêt sans coupure sèche, annulation depuis n'importe quelle instance, PROXY protocol ; image `pgated`, binaires `pgate` et exemple Docker Swarm (voir [`docs/deployment.md`](docs/deployment.md)). Piste d'audit conservée et consultable (`pgate admin audit`), journal des requêtes par base, métriques Prometheus, `/healthz` et `/readyz` (voir [`docs/audit.md`](docs/audit.md)).

## Organisation

| Crate | Rôle |
|---|---|
| `crates/pgate-common` | Types partagés (identité, erreurs) |
| `crates/pgate-ca` | CA interne et format des certificats |
| `crates/pgate-proxy` | `pgated` : port PostgreSQL + API de contrôle (r2e) |
| `crates/pgate-cli` | `pgate` : login, `db ls / connect / proxy` |

Les choix d'architecture sont dans [`docs/adr/`](docs/adr/0001-socle-r2e.md).

| Pour | Lire |
|---|---|
| utiliser pgate (installer la CLI, se connecter, DBeaver) | [`docs/user-guide.md`](docs/user-guide.md) |
| déployer `pgated` (image, répartiteur, plusieurs instances, rotation de la CA) | [`docs/deployment.md`](docs/deployment.md) |
| réagir à une panne ou à un incident de sécurité | [`docs/runbook.md`](docs/runbook.md) |
| savoir quels clients PostgreSQL sont vérifiés | [`docs/compatibility.md`](docs/compatibility.md) |
| ne plus stocker de mot de passe de base (certificat par session) | [`docs/upstream-cert-auth.md`](docs/upstream-cert-auth.md) |

## Lancer en local

Prérequis : Rust (la toolchain est épinglée par `rust-toolchain.toml`), Docker,
OpenSSL.

```sh
./dev/gen-certs.sh        # une fois : certificats TLS de la base cible et de pgated
docker compose up -d      # Keycloak, base cible (TLS), base d'état

cd crates/pgate-proxy     # application.yaml est lu depuis le répertoire courant
# une fois : CA des certificats utilisateurs
cargo run -- ca init --cert ../../dev/certs/user-ca.crt --key ../../dev/certs/user-ca.key
cargo run                 # pgated
```

| Service | Adresse | Identifiants de dev |
|---|---|---|
| API de contrôle `pgated` | http://localhost:8080 (`/api/v1/certs`, `/api/v1/ca`, `/api/v1/proxy`, `/api/v1/databases`, `/api/v1/info`, `/health`, `/healthz`, `/readyz`, `/metrics`) | — |
| Port PostgreSQL `pgated` (mTLS, voir [`docs/proxy.md`](docs/proxy.md)) | `localhost:6432` | certificat de `pgate login` |
| Keycloak | http://localhost:8081 | `admin` / `admin` |
| Base cible `demo` (TLS obligatoire) | `localhost:5441` | `demo_ro` / `demo_ro`, `demo_rw` / `demo_rw` |
| Base d'état | `localhost:5442` | `pgate` / `pgate` |

La CLI (voir [`docs/cli.md`](docs/cli.md)) :

```sh
cargo run -p pgate-cli -- login --server http://localhost:8080   # alice / alice
cargo run -p pgate-cli -- status
cargo run -p pgate-cli -- db ls
cargo run -p pgate-cli -- db connect demo                # psql à travers pgated
cargo run -p pgate-cli -- db proxy demo --port 5433      # tunnel local, sans TLS ni mot de passe
```

### Configuration

`crates/pgate-proxy/application.yaml` porte les valeurs de développement. Les
valeurs sensibles ou propres à un environnement se surchargent par variable :

| Variable | Défaut | |
|---|---|---|
| `PGATE_PG_LISTEN` | `0.0.0.0:6432` | adresse du port PostgreSQL |
| `PGATE_PG_TLS_CERT`, `PGATE_PG_TLS_KEY` | `../../dev/certs/pgated.{crt,key}` | certificat serveur du port PostgreSQL |
| `PGATE_PG_TLS_CA` | `../../dev/certs/pgated.crt` | CA de ce certificat, distribuée aux clients (`GET /api/v1/proxy`) ; vide = CA publique |
| `PGATE_PG_PUBLIC_HOST` | — | hôte du port PostgreSQL vu des clients, s'il diffère de celui de l'API |
| `R2E_SERVER_PORT` | `8080` | port de l'API de contrôle |
| `PGATE_STORE_URL` | base d'état locale | URL de la base d'état (verrous, sessions) ; vide = en mémoire, une seule instance ([`docs/revocation.md`](docs/revocation.md)) |
| `PGATE_POLICY_FILE` | aucun | fichier de règles relu sur `SIGHUP` ([`docs/proxy.md`](docs/proxy.md#autorisation)) |
| `PGATE_DEMO_HOST`, `PGATE_DEMO_TLS_CA` | `localhost`, `../../dev/certs/target-ca.crt` | base cible de démo |
| `PGATE_DEMO_RO_PASSWORD`, `PGATE_DEMO_RW_PASSWORD` | `demo_ro`, `demo_rw` | mots de passe des rôles partagés |
| `PGATE_CA_CERT`, `PGATE_CA_KEY` | `../../dev/certs/user-ca.{crt,key}` | CA des certificats utilisateurs |
| `PGATE_DATABASE_CA_CERT`, `PGATE_DATABASE_CA_KEY` | aucune | CA des certificats que `pgated` présente aux bases en `auth: cert` ([`docs/upstream-cert-auth.md`](docs/upstream-cert-auth.md)) |
| `PGATE_AUTH_ISSUER`, `PGATE_AUTH_JWKS_URL` | realm `pgate` local | realm Keycloak et son JWKS ([`docs/api.md`](docs/api.md)) |
| `PGATE_KEYCLOAK_SYNC_SECRET`, `PGATE_KEYCLOAK_ADMIN_URL` | secret du realm local, dérivée de l'issuer | client `pgate-sync` qui suit Keycloak ; secret vide = pas de suivi ([`docs/keycloak-sync.md`](docs/keycloak-sync.md)) |
| `PGATE_LOG_FORMAT` | `pretty` | `json` en production |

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
```

`cargo test` n'a pas besoin de la stack Docker ; seuls
`cargo test -p pgate-proxy -- --ignored` (tests `keycloak`, `keycloak_sync`,
`postgres`, `store`) s'appuie dessus, et demande aussi `psql`. La CI
(`.github/workflows/ci.yml`, sous Linux et macOS) rejoue ces trois commandes
et construit les deux binaires en release, la CLI sous Windows et l'image
de `pgated` (poussée sur `ghcr.io` depuis `master` et depuis un tag). Un tag
`v*` publie en plus les binaires de la CLI et les scripts d'installation
(`.github/workflows/release.yml`). Ce qui est connu et remis à plus
tard est dans [`TECH_DEBT.md`](TECH_DEBT.md).
