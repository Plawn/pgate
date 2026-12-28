# Configuration de référence

Toutes les clés de `pyled` et toutes les variables d'environnement. Les
autres pages expliquent à quoi servent les réglages ; celle-ci dit lesquels
existent et ce qu'ils valent par défaut.

## Fichiers et variables

`pyled` lit `application.yaml` dans son répertoire courant :

| Contexte | Fichier | Répertoire |
|---|---|---|
| Développement | `crates/pyle-proxy/application.yaml` | `crates/pyle-proxy/` |
| Image | `deploy/application.yaml`, copié en `/etc/pyle/application.yaml` | `/etc/pyle` |
| Démo (`docker compose --profile demo`) | celui de l'image, plus `deploy/demo/application-site.yaml` | `/etc/pyle` |

Dans l'image, `/etc/pyle/application-site.yaml` est posé par-dessus, clé par
clé (profil `site`) : c'est là que vont les bases et la politique d'un site.
Les couches sont décrites dans [Déploiement](deployment.md#configuration).
La démo ([Démarrage rapide en local](quickstart.md#sans-rust--la-démo-en-conteneur)) en
est l'exemple le plus court qui démarre.

Dans ces fichiers :

| Écriture | Lit |
|---|---|
| `${VAR}` | une variable ; absente, le démarrage s'arrête en la nommant |
| `${VAR:défaut}` | une variable, avec une valeur de repli |
| `${file:/chemin}` | le contenu d'un fichier (un secret monté) |
| `${infisical:<clé>}` | un secret Infisical (voir [Fournisseurs de secrets externes](secrets.md)) |
| `${http:<clé>}` | un secret via le fournisseur HTTP/JSON générique (Vault KV, API interne… — voir [Fournisseurs de secrets externes](secrets.md)) |

Toutes les clés qui désignent un certificat ou une clé PEM
(`listener.tls_cert`, `listener.tls_key`, `listener.tls_ca`, `ca.cert`,
`ca.key`, `ca.trusted[]`, `database_ca.cert`, `database_ca.key`,
`databases.<nom>.tls_ca`) acceptent soit un chemin de fichier, soit le PEM
en ligne : une valeur qui commence par `-----BEGIN` (espaces de tête ignorés,
typiquement un bloc YAML `|`) est lue comme le PEM lui-même, sinon comme un
chemin. Une valeur en ligne n'est jamais recopiée dans les messages d'erreur
(`inline PEM` apparaît à la place du chemin).

Toutes les sections sont sous `pyle:`. Une clé inconnue arrête le démarrage :
une faute de frappe ne passe pas inaperçue. La colonne « Défaut » donne la
valeur prise quand la clé est absente du fichier.

## `pyle.devices` — gestion des postes

Voir [l’activation et les exemples](../usage/devices.md). Tout mode actif
requiert `pyle.store.url`.

| Clé | Défaut | Rôle |
|---|---|---|
| `mode` | `disabled` | `manual`, `automatic`, `preapproved` ou `attested`. |
| `default` | `approved` | Niveau minimal parmi `optional`, `approved` et `attested`. |
| `databases.<base>.require` | Hérité | Remplace le niveau par défaut sur cette base. |
| `databases.<base>.roles.<rôle>` | Hérité | Renforce la règle de la base pour ce rôle. |
| `preapproved` | Vide | Table des sujets Keycloak et listes d’empreintes autorisées. |
| `max_per_user` | Sans limite | Entier positif, appareils approuvés ou en attente. |
| `tpm_enrollment` | Absent | Fichier JSON des clés TPM pour un parc mixte. |

## `pyle.listener` — port PostgreSQL

| Clé | Défaut | Rôle |
|---|---|---|
| `listen` | `0.0.0.0:6432` | Adresse d'écoute. |
| `tls_cert`, `tls_key` | — (obligatoires) | Certificat serveur (chaîne PEM, feuille en premier) et sa clé. `pyled` refuse de démarrer sans. |
| `tls_ca` | — | CA (PEM) à laquelle remonte `tls_cert`. Distribuée aux clients par `GET /api/v1/proxy` : `pyle db connect` et le tunnel vérifient le port avec elle. Vide quand le certificat vient d'une CA que les postes connaissent : ils utilisent alors le magasin de leur système. |
| `tls_key_exchange` | `prefer-pq` | Échange de clés TLS du port : `prefer-pq` (hybride `X25519MLKEM768` d'abord, classique sinon), `require-pq` (hybride seul, TLS 1.3 seul) ou `classical`. Voir [Échange de clés post-quantique](../connections/post-quantum.md). |
| `public_host`, `public_port` | hôte de l'API, port de `listen` | Adresse à laquelle les clients atteignent le port, si ce n'est pas celle-là (autre nom DNS, répartiteur TCP). |
| `proxy_protocol` | `false` | `true` derrière un répartiteur TCP qui envoie le PROXY protocol (v1 ou v2). L'en-tête devient obligatoire et il est cru tel quel : voir [Déploiement](deployment.md#adresse-du-client). |
| `max_sessions` | 512 | Sessions authentifiées simultanées, par instance ; au-delà, erreur `53300`. |
| `handshake_timeout_secs` | 10 | Budget de l'accept jusqu'à la fin de l'authentification ; dépassé, la connexion est fermée. |
| `drain_timeout_secs` | 30 | À l'arrêt, temps laissé aux sessions ouvertes pour finir. `0` : fermées aussitôt. |
| `shutdown_timeout_secs` | 5 | Après ce délai, temps laissé aux sessions pour se fermer avant d'être abandonnées. |

Le certificat serveur vient de n'importe quelle PKI (ACME, CA d'entreprise) et
n'a aucun lien avec la CA des certificats utilisateurs. En plus des
`max_sessions` sessions, 64 connexions peuvent être en cours de poignée de
main ; au-delà, la connexion TCP est fermée sans message. L'arrêt est décrit
dans [Déploiement](deployment.md#arrêt-et-mise-à-jour).

## `pyle.auth` — jetons Keycloak

| Clé | Défaut | Rôle |
|---|---|---|
| `issuer` | — | URL du realm (`https://<keycloak>/realms/<realm>`) ; doit égaler le `iss` des jetons. |
| `jwks_url` | `<issuer>/protocol/openid-connect/certs` | À surcharger si `pyled` joint Keycloak par une autre adresse. |
| `audience` | `pyle-api` | Audience exigée, et client qui porte le rôle d'administration. |
| `admin_role` | `pyle-admin` | Rôle client qui ouvre `/api/v1/admin/*`. |
| `cli_client_id` | `pyle-cli` | Client public annoncé à la CLI par `GET /api/v1/auth`. |
| `leeway_secs` | 30 | Tolérance d'horloge. |
| `allow_insecure_jwks_url` | `false` | `true` dans le fichier de développement (Keycloak en HTTP). Jamais en production. |

Ce que Keycloak doit contenir : [Keycloak](../identity/keycloak.md).

## `pyle.console` — console web

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | La vue en lecture seule des administrateurs, sous `/console` ([Console web](../observability/console.md)). `false` : rien n'y est servi. |
| `client_id` | `pyle-console` | Client public Keycloak de la page. `pyled` refuse ses jetons sur toute route qui écrit. |

## `pyle.api` — API de contrôle

| Clé | Défaut | Rôle |
|---|---|---|
| `tpm_enrollment` | absent | Chemin du [registre des clés d’attestation](../usage/enterprise.md). Active le contrôle TPM pour toutes les émissions. |
| `trust_forwarded_for` | `false` | `true` seulement si l'API n'est joignable que par un reverse proxy qui écrase `X-Forwarded-For` : l'adresse du client vient alors de l'en-tête. |
| `cert_rate_limit.max`, `.window_secs` | 10, 60 | Certificats qu'une identité peut demander par fenêtre. |
| `rate_limit.max`, `.window_secs` | 300, 60 | Requêtes d'une identité sur les routes d'administration, la liste des bases et les demandes d'accès. |
| `auth_failure_rate_limit.max`, `.window_secs` | 30, 60 | Jetons refusés par adresse de client. |

`max: 0` désactive une limite ; `window_secs: 0` avec un `max` non nul est
refusé au démarrage. Leur fonctionnement est dans
[Limites de débit](../access/rate-limits.md). L'adresse et le port de l'API sont ceux
du serveur HTTP : voir [Hors de `pyle`](#hors-de-pyle).

## `pyle.ca` — CA des certificats utilisateurs

| Clé | Défaut | Rôle |
|---|---|---|
| `cert` | — | Certificat de la CA qui signe. `pyled` refuse de démarrer sans elle. |
| `key` | — | Sa clé privée (chemin, secret monté ou PEM en ligne). |
| `trusted` | liste vide | Certificats d'autres CA encore acceptés en vérification : l'ancienne CA pendant une rotation ([Rotation de la CA utilisateurs](ca-rotation.md)). |
| `cert_ttl_secs` | 28800 (8 h) | Durée de vie d'un certificat utilisateur, et plafond de ce qu'un client peut demander. Jamais `0` : `pyled` refuse de démarrer. |

Créer la CA et le format des certificats : [Certificats et CA](../reference/certificates.md).

## `pyle.database_ca` — CA bases

Seulement pour les bases en `auth: cert`
([Authentification vers la base par certificat](../connections/upstream-cert-auth.md)). Jamais la CA utilisateurs :
`pyled` refuse de démarrer si c'est le même certificat.

| Clé | Défaut | Rôle |
|---|---|---|
| `cert`, `key` | — | CA (PEM) des certificats que `pyled` présente aux bases. Obligatoires dès qu'une base est en `auth: cert`. |
| `cert_ttl_secs` | 300 | Validité du certificat d'une session. Jamais `0` : `pyled` refuse de démarrer. |

## `pyle.databases.<nom>` — bases cibles

Le nom de l'entrée est celui que les clients demandent (`dbname`) et celui que
la politique cite. Lu au démarrage seulement.

| Clé | Défaut | Rôle |
|---|---|---|
| `host` | — (obligatoire) | Hôte de la cible. |
| `port` | 5432 | |
| `dbname` | le nom de l'entrée | Base sur la cible. |
| `tls` | `verify-full` | `verify-full` ou `disable`. `disable` n'a de sens que pour une base sur la même machine. |
| `tls_ca` | — | Bundle PEM des CA de la cible ; obligatoire en `verify-full`. |
| `tls_server_name` | `host` | Nom DNS ou IP contre lequel vérifier le certificat de la cible (et envoyé en SNI si c'est un nom DNS) à la place de `host`. Utile pour un read replica ou un tunnel dont l'adresse de connexion ne figure pas dans le SAN du certificat. |
| `tls_key_exchange` | `prefer-pq` | Échange de clés TLS vers la cible, mêmes valeurs que sur le port ([Échange de clés post-quantique](../connections/post-quantum.md)). `require-pq` demande `tls: verify-full` et une cible qui connaît l'hybride. |
| `auth` | `scram` | `scram` (mot de passe par rôle), `cert` (certificat signé par `pyled` à chaque session, [Authentification vers la base par certificat](../connections/upstream-cert-auth.md)) ou `rds-iam` (jeton IAM signé à chaque session pour Amazon RDS et Aurora, [Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md)). Vaut pour tous les rôles de la base. `cert` et `rds-iam` demandent `tls: verify-full`. |
| `aws_region` | la région de l'environnement (`AWS_REGION`…) | Région AWS de l'instance, pour `auth: rds-iam` seulement ; refusée avec une autre méthode. Sans région nulle part, `pyled` ne démarre pas. Les identifiants AWS viennent de la chaîne standard, jamais de ce fichier. |
| `roles` | vide | Map `<rôle>: { read_only, password }` ou liste courte `[rôle1, rôle2]` (utile en `auth: cert` ou `auth: rds-iam`). `password` est interdit en `auth: cert` et `auth: rds-iam`. |
| `connect_timeout_secs` | 10 | Budget pour joindre la cible et s'y authentifier. |
| `strict_audit` | absent | [Audit préalable PostgreSQL](../observability/strict.md) avec `directory`, `signing_key_file` et `max_session_bytes`. |
| `log_queries` | `false` | `true` : chaque requête va dans la piste d'audit ([Audit et observabilité](../observability/audit.md#journal-des-requêtes)). |
| `log_queries_max_bytes` | 4096 | Au-delà, le texte journalisé est coupé. |
| `require_acr` | — | Niveau d'authentification demandé pour ouvrir la base : un nombre, un nom, ou la liste des niveaux acceptés ([Authentification renforcée par base](../access/step-up.md)). Un niveau numérique accepte les niveaux supérieurs. |
| `max_auth_age_secs` | — | Âge maximal du login chez Keycloak à l'ouverture d'une session. `0` est refusé. |
| `record_sessions` | `false` | `true` : ce que chaque session exécute et la réponse de la base vont dans l'archive de `pyle.recording` ([Enregistrement des sessions](../observability/session-recording.md)). Refusé au démarrage sans `recording.bucket`. |

La connexion à la cible est décrite dans
[Port PostgreSQL](../reference/proxy.md#connexion-à-la-base-cible).

## `pyle.instances.<nom>` — plusieurs bases sur une même instance

Quand une instance physique héberge plusieurs bases logiques, `pyle.instances`
factorise les paramètres de connexion, d'authentification, d'observabilité et
les rôles partagés. Chaque base logique déclarée sous `databases` est exposée
comme une entrée de `pyle.databases` (les collisions de noms sont refusées au
démarrage).

```yaml
pyle:
  instances:
    pg_prod:
      host: pg-prod-1.internal
      tls_ca: /run/secrets/pg_prod_ca
      auth: cert
      log_queries: true
      roles: [dba_ro, app_rw]
      databases: [billing, users, orders]
```

`databases` accepte soit une liste de noms (`[billing, users]`), soit une map
de surcharges par base (`billing:` ou `billing: {}` héritent de tout). Clés
surchargeables par base : `dbname`, `inherit_roles` (`true` par défaut),
`roles` (fusionné avec ceux de l'instance), `operations`, `strict_audit`,
`connect_timeout_secs`, `log_queries`, `log_queries_max_bytes`,
`record_sessions`, `require_acr`, `max_auth_age_secs`.

## `pyle.policy` — politique d'accès

| Clé | Défaut | Rôle |
|---|---|---|
| `rules` | liste vide | Règles `{ group, database | databases, roles }`, fixes pour la vie du processus. |
| `requestable` | liste vide | Ce qui peut être demandé pour un temps : `{ group, database | databases, roles, approvers, max_ttl_secs }`. |
| `file` | — | Fichier YAML de même forme (`rules:`, `requestable:`), relu sur `SIGHUP` ; ses règles s'ajoutent aux précédentes. |

Écrire et recharger la politique : [Politique d'accès](../access/policy.md).

## `pyle.access_requests` — accès sur demande

| Clé | Défaut | Rôle |
|---|---|---|
| `webhook_url` | — | Où poster chaque nouvelle demande (`{"text": …}`, format d'un webhook entrant Slack). Vide : personne n'est prévenu. À traiter comme un secret. |
| `webhook_timeout_secs` | 5 | Délai de cet envoi, qui ne retient jamais la demande. |

La fonction demande `pyle.store.url` ; sans base d'état les routes
répondent `501`. Voir [Accès temporaire sur demande](../access/access-requests.md).

## `pyle.store` — base d'état

| Clé | Défaut | Rôle |
|---|---|---|
| `url` | — | `postgres://…` de la base d'état. Vide : tout reste en mémoire, pour une seule instance, et les verrous sont perdus au redémarrage. |
| `resync_secs` | 3 | Relecture périodique des verrous. |
| `max_staleness_secs` | 15 | Âge au-delà duquel la copie des verrous n'est plus crue : nouvelles connexions et certificats sont refusés. |
| `connect_timeout_secs` | 5 | Délai de connexion au démarrage. |

Ce que contient la base d'état et ce qui se passe quand elle tombe :
[Révocation](../access/revocation.md#fonctionnement).

## `pyle.keycloak_sync` — suivi de Keycloak

| Clé | Défaut | Rôle |
|---|---|---|
| `client_id` | `pyle-sync` | Client confidentiel dont le compte de service lit les utilisateurs et leurs groupes. |
| `client_secret` | — | Vide : Keycloak n'est pas suivi (signalé au démarrage). |
| `interval_secs` | 30 | Période des cycles : borne le délai de prise en compte d'un changement. |
| `timeout_secs` | 5 | Budget d'une requête à Keycloak. |
| `admin_url` | dérivée de `auth.issuer` | `https://<keycloak>/admin/realms/<realm>`, quand `pyled` joint Keycloak par une autre adresse que l'issuer public. Le jeton est demandé sur ce même hôte. |

L'URL doit être en `https` : le secret du client y circule (`http` n'est
accepté qu'avec `auth.allow_insecure_jwks_url`, pour le développement). Voir
[Suivi de Keycloak](../identity/keycloak-sync.md).

## `pyle.sync_webhook` — l'annuaire prévient

| Clé | Défaut | Rôle |
|---|---|---|
| `secret` | — | Jeton porteur de l'appelant de `POST /api/v1/sync/users`. Vide : la route n'existe pas. |

Voir [Webhook de l'annuaire](../identity/sync-webhook.md).

## `pyle.audit` — piste d'audit

| Clé | Défaut | Rôle |
|---|---|---|
| `store` | `true` | Écrit aussi les événements dans la base d'état (`pyle admin audit`). `false` : logs seulement. |
| `retention_days` | 90 | Durée de conservation ; `0` garde tout. |

Voir [Audit et observabilité](../observability/audit.md).

## `pyle.recording` — enregistrement des sessions

L'archive des bases en `record_sessions: true` : un bucket S3 sous Object
Lock. Les identifiants AWS viennent de la chaîne standard, jamais de ce
fichier.

| Clé | Défaut | Rôle |
|---|---|---|
| `bucket` | vide | Le bucket. Vide : pas d'archive, `record_sessions` est refusé et la relecture répond `501`. |
| `prefix` | vide | Mis devant chaque clé (`prod/`). Lettres, chiffres, `-`, `_`, `.`, `/`. |
| `region` | la région de l'environnement (`AWS_REGION`…) | Région du bucket. Sans région nulle part ni `endpoint`, `pyled` ne démarre pas. |
| `endpoint` | vide | Adresse d'un service compatible S3 (MinIO…), le bucket dans le chemin. Vide : Amazon S3. |
| `object_lock` | `compliance` | `compliance`, `governance` ou `bucket-default` (rien n'est demandé, la rétention par défaut du bucket s'applique). |
| `retention_days` | 365 | Durée du verrou de chaque segment ; jamais `0`. Sans effet en `bucket-default`. |
| `max_statement_bytes` | 16384 | Au-delà, le texte enregistré est coupé. |
| `queue_statements` | 4096 | Requêtes d'une session qui peuvent attendre d'être écrites ; au-delà elles sont perdues, et comptées. |
| `segment_bytes` | 1048576 | Un segment est écrit quand il atteint cette taille (avant compression)… |
| `flush_secs` | 10 | …ou après ce délai. |

Voir [Enregistrement des sessions](../observability/session-recording.md).

Sont refusées à la lecture, avec la clé en cause : une valeur nulle pour une
durée de vie de certificat, `max_auth_age_secs`, `webhook_timeout_secs`,
`retention_days`, `queue_statements`, `segment_bytes` ou `flush_secs` ; un
`console.client_id` vide ; `require_acr: []`. `resync_secs`,
`interval_secs` et `timeout_secs` à `0` valent `1`.

## Hors de `pyle`

Clés du socle r2e, dans les mêmes fichiers :

| Clé | Valeur livrée | Rôle |
|---|---|---|
| `server.host`, `server.port` | `0.0.0.0`, `8080` | Adresse de l'API de contrôle. |
| `server.drain-timeout` | `10s` | À l'arrêt, temps laissé aux requêtes HTTP en cours. |
| `tracing.format` | `pretty` en développement, `json` dans l'image | Format des logs. |
| `r2e.profile` | `site` dans l'image | Fait lire `application-site.yaml`. |

## Variables d'environnement

Les variables n'existent que par les `${…}` des deux fichiers livrés, sauf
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
| `PYLE_DEMO_LOG_QUERIES` | `strict_audit` | absent | [Audit préalable PostgreSQL](../observability/strict.md) avec `directory`, `signing_key_file` et `max_session_bytes`. |
| `log_queries` | `false` |
| `PYLE_DEMO_RECORD_SESSIONS` | `record_sessions` | `false` |
| `PYLE_DEMO_RO_PASSWORD` | `roles.demo_ro.password` | `demo_ro` |
| `PYLE_DEMO_RW_PASSWORD` | `roles.demo_rw.password` | `demo_rw` |

Une clé sans variable se règle dans `application-site.yaml`, où l'on peut
aussi écrire ses propres `${…}`.

## Contrat de configuration

Les tests `config_schema` chargent les valeurs absentes, vides et invalides
avec les types Rust réellement utilisés. Le test
`dev_configuration_matches_the_schema` passe aussi par le chargement r2e.
Une dérivation automatique avec `schemars` demanderait des descriptions
spécifiques pour les clés vides transformées en absence, les niveaux ACR
sous forme scalaire ou liste, les secrets et la substitution des variables
d'environnement. Le [schéma JSON publié](../reference/pyle.schema.json) décrit la section
`pyle` après substitution des variables, selon JSON Schema 2020-12.
Extraire cette section pour la valider. Les contraintes entre champs, les
adresses de socket, les fichiers de certificats et les privilèges des rôles
restent à vérifier au chargement du serveur. La désérialisation accepte
des noms de moteurs du SDK que le serveur peut ensuite refuser.

Avec `jsonschema==4.25.1`, lancer `python3 scripts/check-config-schema.py`
puis `cargo test -p pyle-proxy --locked --test config_schema`. Les deux
contrôles partagent les cas de `tests/contracts/configuration.json`. Le test
Rust vérifie également les valeurs par défaut publiées. Pour le champ MDM
`serial_source`, le JSON `{"oid":"1.2.3"}` correspond au tag YAML `!oid '1.2.3'`.
