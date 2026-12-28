# Variables d'environnement

Ces tableaux recensent les variables des deux fichiers livrés et
`R2E_SERVER_PORT`, que le socle r2e lit lui-même par-dessus `server.port`. La
colonne « Image » donne le défaut de `deploy/application.yaml`, la colonne
« Développement » celui de `crates/pyle-proxy/application.yaml`.

| Variable | Clé | Image | Développement |
|---|---|---|---|
| `PYLE_AUTH_ISSUER` | `auth.issuer` | — (obligatoire) | `http://localhost:8081/realms/pyle` |
| `PYLE_AUTH_JWKS_URL` | `auth.jwks_url` | vide | vide |
| `PYLE_CONSOLE_ENABLED` | `console.enabled` | `true` | `true` |
| `PYLE_STORE_URL` | `store.url` | — (obligatoire) | `postgres://pyle:pyle@localhost:5442/pyle` |
| `PYLE_PG_LISTEN` | `listener.listen` | `0.0.0.0:6432` | `0.0.0.0:6432` |
| `PYLE_PG_TLS_CERT` | `listener.tls_cert` | `/run/secrets/pyle_pg_tls_cert` | `../../dev/certs/pyled.crt` |
| `PYLE_PG_TLS_KEY` | `listener.tls_key` | `/run/secrets/pyle_pg_tls_key` | `../../dev/certs/pyled.key` |
| `PYLE_PG_TLS_CA` | `listener.tls_ca` | vide | `../../dev/certs/pyled.crt` |
| `PYLE_PG_PUBLIC_HOST` | `listener.public_host` | vide | vide |
| `PYLE_PG_PROXY_PROTOCOL` | `listener.proxy_protocol` | `false` | `false` |
| `PYLE_PG_DRAIN_TIMEOUT_SECS` | `listener.drain_timeout_secs` | `30` | `30` |
| `PYLE_API_TRUST_FORWARDED_FOR` | `api.trust_forwarded_for` | `false` | (pas de variable) |
| `PYLE_CA_CERT` | `ca.cert` | `/run/secrets/pyle_user_ca_cert` | `../../dev/certs/user-ca.crt` |
| `PYLE_CA_KEY` | `ca.key` | `/run/secrets/pyle_user_ca_key` | `../../dev/certs/user-ca.key` |
| `PYLE_DATABASE_CA_CERT` | `database_ca.cert` | vide | vide |
| `PYLE_DATABASE_CA_KEY` | `database_ca.key` | vide | vide |
| `PYLE_POLICY_FILE` | `policy.file` | vide | vide |
| `PYLE_KEYCLOAK_SYNC_CLIENT_ID` | `keycloak_sync.client_id` | `pyle-sync` | (pas de variable) |
| `PYLE_KEYCLOAK_SYNC_SECRET` | `keycloak_sync.client_secret` | vide | `pyle-sync-dev-secret` |
| `PYLE_KEYCLOAK_ADMIN_URL` | `keycloak_sync.admin_url` | vide | vide |
| `PYLE_SYNC_WEBHOOK_SECRET` | `sync_webhook.secret` | vide | `pyle-webhook-dev-secret` |
| `PYLE_ACCESS_WEBHOOK_URL` | `access_requests.webhook_url` | vide | vide |
| `PYLE_RECORDING_BUCKET` | `recording.bucket` | vide | vide |
| `PYLE_RECORDING_PREFIX` | `recording.prefix` | vide | vide |
| `PYLE_RECORDING_REGION` | `recording.region` | vide | vide |
| `PYLE_RECORDING_ENDPOINT` | `recording.endpoint` | vide | vide |
| `PYLE_LOG_FORMAT` | `tracing.format` | `json` | `pretty` |
| `R2E_SERVER_PORT` | `server.port` | `8080` | `8080` |

Variables du seul fichier de développement, pour la base `demo` :

| Variable | Clé (`databases.demo.…`) | Défaut |
|---|---|---|
| `PYLE_DEMO_HOST` | `host` | `localhost` |
| `PYLE_DEMO_TLS_CA` | `tls_ca` | `../../dev/certs/target-ca.crt` |
| `PYLE_DEMO_LOG_QUERIES` | `log_queries` | `false` |
| `PYLE_DEMO_RECORD_SESSIONS` | `record_sessions` | `false` |
| `PYLE_DEMO_RO_PASSWORD` | `roles.demo_ro.password` | `demo_ro` |
| `PYLE_DEMO_RW_PASSWORD` | `roles.demo_rw.password` | `demo_rw` |

Une clé sans variable se règle dans `application-site.yaml`, où l'on peut
aussi écrire ses propres `${…}`.

Voir la [configuration de référence](configuration.md) pour les clés YAML
et les [fournisseurs de secrets](secrets.md) pour Infisical et HTTP/JSON.
