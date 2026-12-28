# Configuration de référence

Cette page présente les sections de `pyled` et leurs valeurs par défaut.
Deux pages détaillent les [bases et instances](databases.md) et les
[variables d'environnement](environment.md).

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

Dans ces fichiers :

| Écriture | Lit |
|---|---|
| `${VAR}` | une variable ; absente, le démarrage s'arrête en la nommant |
| `${VAR:défaut}` | une variable, avec une valeur de repli |
| `${file:/chemin}` | le contenu d'un fichier (un secret monté) |
| `${infisical:<clé>}` | un secret Infisical (voir [Fournisseurs de secrets externes](secrets.md)) |
| `${http:<clé>}` | un secret via le fournisseur HTTP/JSON générique (Vault KV, API interne… — voir [Fournisseurs de secrets externes](secrets.md)) |

Les réglages PEM suivants
(`listener.tls_cert`, `listener.tls_key`, `listener.tls_ca`, `ca.cert`,
`ca.key`, `ca.trusted[]`, `database_ca.cert`, `database_ca.key`,
`databases.<nom>.tls_ca`, `instances.<nom>.tls_ca`) acceptent soit un chemin de fichier, soit le PEM
en ligne : une valeur qui commence par `-----BEGIN` (espaces de tête ignorés,
typiquement un bloc YAML `|`) est lue comme le PEM lui-même, sinon comme un
chemin. Une valeur en ligne n'est jamais recopiée dans les messages d'erreur
(`inline PEM` apparaît à la place du chemin).

Une clé inconnue sous `pyle:` arrête le démarrage.

## `pyle.devices` — gestion des postes

Voir [l’activation et les exemples](../usage/devices.md). Tout mode actif
requiert `pyle.store.url`.

| Clé | Défaut | Rôle |
|---|---|---|
| `mode` | `disabled` | `manual`, `automatic`, `preapproved`, `managed` ou `attested`. |
| `default` | `approved` | Niveau minimal parmi `optional`, `approved`, `managed` et `attested`. |
| `databases.<base>.require` | Hérité | Remplace le niveau par défaut sur cette base. |
| `databases.<base>.roles.<rôle>` | Hérité | Renforce la règle de la base pour ce rôle. |
| `preapproved` | Vide | Table des sujets Keycloak et listes d’empreintes autorisées. |
| `max_per_user` | Sans limite | Entier positif, appareils approuvés ou en attente. |
| `tpm_enrollment` | Absent | Fichier JSON des clés TPM pour un parc mixte. Incompatible avec `api.tpm_enrollment`. |
| `mdm` | Inactif | [CA des postes gérés et suivi de conformité](../usage/macos-mdm.md). `managed` exige `mdm.ca_certs`. |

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

## `pyle.listeners` — ports par protocole

Déclarer un port pour chaque protocole utilisé (`postgres`, `mysql`,
`clickhouse_http`, `clickhouse_native`). PostgreSQL utilise `listener`
en l'absence de `listeners.postgres`. Voir les [ports et les règles
d'héritage TLS](../connections/multi-engines.md#configuration).

## `pyle.ssh` — bastion

`enabled` vaut `false`. Le [bastion SSH](../usage/ssh.md) utilise `listener`
(port 2222 par défaut), `user_ca`, `upstream_ca`, `host_ca` et `hosts`.
Les droits se définissent dans `pyle.policy.ssh_rules` et `ssh_requestable`.

<a id="pyleauth--jetons-keycloak"></a>

## `pyle.auth` — jetons OIDC

| Clé | Défaut | Rôle |
|---|---|---|
| `issuer` | — | URL de l'émetteur, identique au `iss` des jetons. |
| `jwks_url` | `<issuer>/protocol/openid-connect/certs` | Indiquer l'URL exacte du JWKS si elle diffère de celle de Keycloak. |
| `audience` | `pyle-api` | Audience exigée, et client qui porte le rôle d'administration. |
| `admin_role` | `pyle-admin` | Rôle client qui ouvre `/api/v1/admin/*`. |
| `admin_groups` | liste vide | Groupes OIDC qui donnent également les droits d'administration. |
| `groups_claim` | `groups` | Chemin du champ portant les groupes, par exemple `realm_access.roles`. |
| `username_claim` | `preferred_username` | Champ portant le nom d'utilisateur. |
| `workload` | absent | [Émetteur réservé aux jobs](../usage/workloads.md), sans connexion humaine. |
| `cli_client_id` | `pyle-cli` | Client public annoncé à la CLI par `GET /api/v1/auth`. |
| `leeway_secs` | 30 | Tolérance d'horloge. |
| `allow_insecure_jwks_url` | `false` | `true` dans le fichier de développement (Keycloak en HTTP). Jamais en production. |

Voir les exemples [Keycloak](../identity/keycloak.md) et [OIDC générique](../identity/oidc-scim.md).

## `pyle.scim` — provisionnement

`bearer_token` active [SCIM 2.0](../identity/oidc-scim.md) avec `pyle.store.url`.
Par défaut, `allow_username_as_sub: false` exige le sujet OIDC dans `externalId`.

## `pyle.console` — console web

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` | La vue des administrateurs, sous `/console` ([Console web](../observability/console.md)). `false` : rien n'y est servi. |
| `client_id` | `pyle-console` | Client public OIDC de la page, identifié par `azp`. |
| `actions` | liste vide | Lecture seule par défaut. Chaque [action facultative](../observability/console.md#actions-facultatives) exige aussi le rôle client associé. |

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
| `signer` | absent | [Vault Transit ou AWS KMS](kms-signers.md) à la place de `key`. |
| `trusted` | liste vide | Certificats d'autres CA encore acceptés en vérification : l'ancienne CA pendant une rotation ([Rotation de la CA utilisateurs](ca-rotation.md)). |
| `cert_ttl_secs` | 28800 (8 h) | Durée de vie d'un certificat utilisateur, et plafond de ce qu'un client peut demander. Jamais `0` : `pyled` refuse de démarrer. |

Créer la CA et le format des certificats : [Certificats et CA](../reference/certificates.md).

## `pyle.database_ca` — CA bases

Seulement pour les bases en `auth: cert`
([Authentification vers la base par certificat](../connections/upstream-cert-auth.md)). Jamais la CA utilisateurs :
`pyled` refuse une clé publique commune avec `ca.cert` ou `ca.trusted`.

| Clé | Défaut | Rôle |
|---|---|---|
| `cert` | — | Certificat PEM obligatoire dès qu'une base utilise `auth: cert`. |
| `key` ou `signer` | — | Clé privée ou [signataire distant](kms-signers.md) de cette CA. |
| `cert_ttl_secs` | 300 | Validité du certificat d'une session. Jamais `0` : `pyled` refuse de démarrer. |

## `pyle.databases.<nom>` — bases cibles

Voir les [réglages par cible](databases.md) pour le moteur, le port, l'authentification et l'audit.

## `pyle.instances.<nom>` — plusieurs bases sur une même instance

Déclarer les réglages partagés une seule fois, puis les bases dans `databases`.
Les deux sections alimentent le même catalogue. Voir les [exemples d'héritage
et de surcharge](databases.md#partager-une-instance).

## `pyle.policy` — politique d'accès

| Clé | Défaut | Rôle |
|---|---|---|
| `rules` | liste vide | Droits permanents par `group`, `database` ou `databases` et `roles`. |
| `requestable` | liste vide | Droits temporaires avec les mêmes champs, plus `approvers` et `max_ttl_secs`. |
| `observe` | absent | [Politique SQL candidate](../access/policy-review.md#observer-une-politique-en-ligne) évaluée pour l'audit. |
| `ssh_rules`, `ssh_requestable` | listes vides | Comptes SSH accessibles en permanence ou sur demande. |
| `file` | — | Fichier YAML de même forme (`rules:`, `requestable:`), relu sur `SIGHUP` ; ses règles s'ajoutent aux précédentes. |

Écrire et recharger la politique : [Politique d'accès](../access/policy.md).

## `pyle.access_requests` — accès sur demande

| Clé | Défaut | Rôle |
|---|---|---|
| `webhook_url` | — | Où poster chaque nouvelle demande (`{"text": …}`, format d'un webhook entrant Slack). Vide : personne n'est prévenu. À traiter comme un secret. |
| `webhook_format` | `generic` | `generic`, `slack_blocks` ou `teams_adaptive_card`. |
| `slack_signing_secret`, `teams_webhook_secret` | absents | Vérification des [approbations interactives](../access/access-requests.md#approbations-interactives-slack-et-microsoft-teams). |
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
| `store` | `true` | Écrit aussi les événements dans la base d'état (`pyle admin audit`). `false` désactive l'écriture en base. |
| `redact_content` | `false` | Masque le contenu SQL et SSH des nouveaux événements et enregistrements. |
| `spool` | absent | File locale pour les lots destinés à la base d'état (`directory`, `max_bytes`). |
| `siem` | liste vide | [Collecteurs externes](../observability/siem.md). |
| `retention_days` | 90 | Durée de conservation ; `0` garde tout. |

Voir [Audit et observabilité](../observability/audit.md).

## `pyle.recording` — enregistrement des sessions

L'archive des bases en `record_sessions: true` : un bucket S3 sous Object
Lock. Les identifiants AWS viennent de la chaîne standard, jamais de ce
fichier.

| Clé | Défaut | Rôle |
|---|---|---|
| `bucket` | vide | Le bucket. Vide : pas d'archive, `record_sessions` est refusé et la relecture répond `501`. |
| `live_ssh` | `false` | [Suivi de la sortie SSH](../observability/console.md#simulation-et-suivi-ssh) des sessions enregistrées sur cette instance. |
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
`recording.retention_days`, `queue_statements`, `segment_bytes` ou `flush_secs` ; un
`console.client_id` vide ; `require_acr: []`. `resync_secs`,
`interval_secs` et `timeout_secs` à `0` valent `1`.

## Hors de `pyle`

Les [fournisseurs de secrets](secrets.md) utilisent les sections racine
`infisical` et `http`. Les autres clés du socle r2e figurent ci-dessous.

| Clé | Valeur livrée | Rôle |
|---|---|---|
| `server.host`, `server.port` | `0.0.0.0`, `8080` | Adresse de l'API de contrôle. |
| `server.drain-timeout` | `10s` | À l'arrêt, temps laissé aux requêtes HTTP en cours. |
| `tracing.format` | `pretty` en développement, `json` dans l'image | Format des logs. |
| `r2e.profile` | `site` dans l'image | Fait lire `application-site.yaml`. |

## Variables d'environnement

Le [tableau des variables](environment.md) compare les valeurs fournies dans
l'image et en développement, y compris les réglages de la base `demo`.

## Contrat de configuration

Le [schéma JSON](../reference/pyle.schema.json) décrit la section `pyle`
après substitution des variables et secrets (JSON Schema 2020-12).
Valider cette section seule. Le serveur vérifie aussi la compatibilité des
moteurs et des méthodes d'authentification, les fichiers et les dépendances
entre sections. Pour `serial_source` du MDM, le JSON `{"oid":"1.2.3"}`
correspond au tag YAML `!oid '1.2.3'`.

Avec `jsonschema==4.25.1`, lancer `python3 scripts/check-config-schema.py`
puis `cargo test -p pyle-proxy --locked --test config_schema`. Les deux
contrôles partagent les cas de `tests/contracts/configuration.json`.
