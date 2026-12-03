# Démarrage rapide en local

Toute la chaîne sur un poste : Keycloak, une base cible, la base d'état,
`pgated` et la CLI. Pour un vrai déploiement, voir
[`deployment.md`](deployment.md).

Prérequis : Rust (la toolchain est épinglée par `rust-toolchain.toml`),
Docker, OpenSSL, et `psql` pour `pgate db connect`.

## 1. Certificats et services

```sh
./dev/gen-certs.sh        # une fois
docker compose up -d      # Keycloak, base cible (TLS), base d'état
```

`dev/gen-certs.sh` écrit dans `dev/certs/` (ignoré par git) :

| Fichiers | Rôle |
|---|---|
| `target-ca.crt`, `target.{crt,key}` | CA privée et certificat serveur de la base cible |
| `pgated.{crt,key}` | certificat serveur auto-signé du port PostgreSQL de `pgated` |
| `db-ca.{crt,key}` | CA bases, pour le rôle qui s'authentifie par certificat ([`upstream-cert-auth.md`](upstream-cert-auth.md)) |

Le script garde les fichiers existants, sauf avec `--force`.

## 2. Lancer `pgated`

```sh
cd crates/pgate-proxy     # application.yaml est lu depuis le répertoire courant
# une fois : CA des certificats utilisateurs
cargo run -- ca init --cert ../../dev/certs/user-ca.crt --key ../../dev/certs/user-ca.key
cargo run                 # pgated
```

| Service | Adresse | Identifiants de dev |
|---|---|---|
| API de contrôle `pgated` | `http://localhost:8080` | — |
| Port PostgreSQL `pgated` (mTLS) | `localhost:6432` | certificat de `pgate login` |
| Keycloak | `http://localhost:8081` | `admin` / `admin` |
| Base cible `demo` (TLS obligatoire) | `localhost:5441` | `demo_ro` / `demo_ro`, `demo_rw` / `demo_rw` |
| Base d'état | `localhost:5442` | `pgate` / `pgate` |

Les valeurs de développement sont dans `crates/pgate-proxy/application.yaml` ;
chaque clé et chaque variable est décrite dans
[`configuration.md`](configuration.md).

## 3. Se connecter et ouvrir la base

```sh
cargo run -p pgate-cli -- login --server http://localhost:8080   # alice / alice
cargo run -p pgate-cli -- status
cargo run -p pgate-cli -- db ls
cargo run -p pgate-cli -- db connect demo                # psql à travers pgated
cargo run -p pgate-cli -- db proxy demo --port 5433      # tunnel local, sans TLS ni mot de passe
```

La politique de développement :

| Groupe Keycloak | Base | Rôles |
|---|---|---|
| `db-app-read` | `demo` | `demo_ro` |
| `db-app-write` | `demo` | `demo_ro`, `demo_rw` |

Les utilisateurs du realm de développement et leurs groupes sont décrits dans
[`keycloak.md`](keycloak.md#realm-de-développement). Le détail des commandes
est dans [`cli.md`](cli.md).

## Ensuite

- Verrouiller une identité, fermer une session : [`revocation.md`](revocation.md).
- Lire la piste d'audit : [`audit.md`](audit.md).
- Rejouer la suite de bout en bout : [`compatibility.md`](compatibility.md#lancer-la-suite).
