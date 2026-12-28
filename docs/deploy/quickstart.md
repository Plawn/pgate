# Démarrage rapide en local

Toute la chaîne sur un poste : Keycloak, une base cible, la base d'état,
`pyled` et la CLI. Pour un vrai déploiement, voir
[Déploiement](deployment.md).

Prérequis : Rust (la toolchain est épinglée par `rust-toolchain.toml`),
Docker, OpenSSL, et `psql` pour `pyle db connect`.

## 1. Certificats et services

```sh
./dev/gen-certs.sh        # une fois
docker compose up -d      # Keycloak, base cible (TLS), base d'état
```

`dev/gen-certs.sh` écrit dans `dev/certs/` (ignoré par git) :

| Fichiers | Rôle |
|---|---|
| `target-ca.crt`, `target.{crt,key}` | CA privée et certificat serveur de la base cible |
| `pyled.{crt,key}` | certificat serveur auto-signé du port PostgreSQL de `pyled` |
| `db-ca.{crt,key}` | CA bases, pour le rôle qui s'authentifie par certificat ([Authentification vers la base par certificat](../connections/upstream-cert-auth.md)) |

Le script garde les fichiers existants, sauf avec `--force`.

Pour essayer l'[enregistrement des sessions](../observability/session-recording.md), un MinIO
est aussi dans `docker-compose.yml` ; `dev/minio-bucket.sh` y crée le bucket
et dit avec quelles variables lancer `pyled`.

## 2. Lancer `pyled`

```sh
cd crates/pyle-proxy     # application.yaml est lu depuis le répertoire courant
# une fois : CA des certificats utilisateurs
cargo run -- ca init --cert ../../dev/certs/user-ca.crt --key ../../dev/certs/user-ca.key
cargo run                 # pyled
```

| Service | Adresse | Identifiants de dev |
|---|---|---|
| API de contrôle `pyled` | `http://localhost:8080` | — |
| Port PostgreSQL `pyled` (mTLS) | `localhost:6432` | certificat de `pyle login` |
| Keycloak | `http://localhost:8081` | `admin` / `admin` |
| Base cible `demo` (TLS obligatoire) | `localhost:5441` | `demo_ro` / `demo_ro`, `demo_rw` / `demo_rw` |
| Base d'état | `localhost:5442` | `pyle` / `pyle` |

Les valeurs de développement sont dans `crates/pyle-proxy/application.yaml` ;
chaque clé et chaque variable est décrite dans
[Configuration de référence](configuration.md).

## 3. Se connecter et ouvrir la base

```sh
cargo run -p pyle-cli -- login --server http://localhost:8080   # alice / alice
cargo run -p pyle-cli -- status
cargo run -p pyle-cli -- db ls
cargo run -p pyle-cli -- db connect demo                # psql à travers pyled
cargo run -p pyle-cli -- db proxy demo --port 5433      # tunnel local avec mot de passe temporaire
```

Dans un client graphique, utiliser `127.0.0.1:5433`, la base `demo` et
le mot de passe affiché par le tunnel. Voir le [guide utilisateur](../usage/user-guide.md#avec-dbeaver-datagrip-pgadmin).

La politique de développement :

| Groupe Keycloak | Base | Rôles |
|---|---|---|
| `db-app-read` | `demo` | `demo_ro` |
| `db-app-write` | `demo` | `demo_ro`, `demo_rw` |

Les utilisateurs du realm de développement et leurs groupes sont décrits dans
[Keycloak](../identity/keycloak.md#realm-de-développement). Le détail des commandes
est dans [CLI `pyle`](../usage/cli.md).

## Sans Rust : la démo en conteneur

Pour voir tourner `pyled` tel qu'il est livré, sans le compiler sur le
poste : le profil `demo` de `docker-compose.yml` construit l'image et la lance
sur les mêmes services, aux mêmes adresses. Il remplace l'étape 2 (ne pas
lancer les deux à la fois : mêmes ports).

```sh
./dev/gen-certs.sh                            # une fois
docker compose --profile demo up -d --build   # première construction : quelques minutes
docker compose --profile demo logs -f pyled
```

La configuration est celle de l'image
([`deploy/application.yaml`](https://github.com/Plawn/pgate/blob/master/deploy/application.yaml)),
complétée comme le ferait un site par un `application-site.yaml` :
[`deploy/demo/application-site.yaml`](https://github.com/Plawn/pgate/blob/master/deploy/demo/application-site.yaml)
(la base `demo`, la politique ci-dessus, les secrets du realm de
développement, `log_queries` activé) et par les variables `PYLE_*` du service
`pyled` dans `docker-compose.yml`. C'est le plus court exemple complet d'une
configuration qui démarre ; rien n'y est à reprendre tel quel en production.

La CA utilisateurs est créée au premier démarrage
(`pyled ca init --if-missing`) et gardée dans le volume `pyled-demo` :
`docker compose --profile demo down -v` la supprime, et les certificats déjà
émis avec.

Il reste à avoir la CLI : `cargo run -p pyle-cli -- …` comme à l'étape 3, ou
un binaire publié ([Guide utilisateur](../usage/user-guide.md)).

## Ensuite

- Verrouiller une identité, fermer une session : [Révocation](../access/revocation.md).
- Lire la piste d'audit : [Audit et observabilité](../observability/audit.md).
- Rejouer la suite de bout en bout : [Compatibilité des clients](../usage/compatibility.md#lancer-la-suite).
