# API de contrôle

`pyled` expose une API HTTP sur le port 8080 par défaut. La CLI l'utilise
pour échanger un jeton OIDC contre un certificat client de courte durée.

| Route | Authentification | Rôle |
|---|---|---|
| `POST /api/v1/certs/device` | jeton | Complète une émission avec preuve du poste. |
| `GET /api/v1/devices` | jeton | Inventaire du seul sujet connecté. |
| `GET /api/v1/admin/devices` | administrateur | Inventaire complet. |
| `POST /api/v1/admin/devices/approve`, `…/revoke` | administrateur | Approuve ou révoque une empreinte. |
| `POST /api/v1/certs/challenge` | jeton | Produit un défi à usage unique pour une identité inscrite au contrôle TPM. |
| `POST /api/v1/certs` | jeton | Signe un CSR pour l'identité du token ([plus bas](#post-apiv1certs)). |
| `GET /api/v1/ssh/ca` | aucune | Clé d'hôte du bastion et clé publique de sa CA d'hôtes si configurée. |
| `GET /api/v1/ssh/hosts` | jeton | Hôtes, comptes et redirections autorisés sur le [bastion](../usage/ssh.md). |
| `POST /api/v1/ssh/certs` | jeton | Signe une clé publique OpenSSH. |
| `GET /api/v1/admin/delegations`, `POST …/delegations/revoke` | administrateur | [Lister et révoquer les certificats délégués](../usage/cli-run.md#consulter-et-révoquer-une-délégation). |
| `GET /api/v1/databases` | jeton | Bases et rôles ouverts à l'identité du token ([plus bas](#get-apiv1databases)). |
| `POST`, `GET /api/v1/requests` | jeton | Demander un rôle pour un temps, suivre ses demandes : [Accès temporaire sur demande](../access/access-requests.md#api). |
| `GET /api/v1/admin/requests`, `POST …/requests/{id}/approve`, `…/deny` | jeton d'un approbateur (lister : ou d'un administrateur) | Répondre aux demandes : [Accès temporaire sur demande](../access/access-requests.md#api). |
| `GET`, `POST /api/v1/admin/locks`, `DELETE …/locks/{user}` | administrateur | Verrous : [Révocation](../access/revocation.md). |
| `GET /api/v1/admin/sessions`, `DELETE …/sessions/{id}` | administrateur | Sessions ouvertes, en fermer une : [Révocation](../access/revocation.md). |
| `GET /api/v1/admin/audit` | administrateur | Piste d'audit ([plus bas](#get-apiv1adminaudit)). |
| `GET /api/v1/admin/sessions/{id}/recording` | administrateur | Une session enregistrée ([plus bas](#get-apiv1adminsessionsidrecording)). |
| `GET /api/v1/admin/sessions/{id}/recording/cast` | administrateur | Exporte l'enregistrement SSH au format asciinema v2. |
| `POST /api/v1/admin/sessions/{id}/live` | administrateur | [Sortie récente](../observability/console.md#simulation-et-suivi-ssh) d'une session SSH enregistrée sur cette instance. |
| `POST /api/v1/admin/policy/simulate` | administrateur | Simule les droits pour `sub`, `username` et `groups` (128 groupes au plus). |
| `GET /api/v1/admin/console` | administrateur | Entrée de la console web ([plus bas](#get-apiv1console-get-apiv1adminconsole)). |
| `POST /api/v1/sync/users` | le secret du webhook | L'annuaire signale un compte modifié : [Webhook de l'annuaire](../identity/sync-webhook.md). |
| `GET /api/v1/ca` | aucune | CA utilisateurs acceptées : `{ "ca_chain": "<PEM>" }`. |
| `GET /api/v1/auth` | aucune | Où la CLI doit se connecter : `{ "issuer", "client_id" }`. |
| `GET /api/v1/proxy` | aucune | Adresses SQL, CA et bastion SSH ([plus bas](#get-apiv1proxy)). |
| `GET /api/v1/console` | aucune | Client et issuer de la console web. |
| `GET /api/v1/info` | aucune | `{ "name", "version", "pg_listen" }` ; `pg_listen` est l'adresse où le port PostgreSQL écoute, `null` tant qu'il ne sert pas. |
| `GET /health`, `/healthz`, `/readyz`, `/metrics` | aucune | Sondes et métriques Prometheus ([Audit et observabilité](../observability/audit.md#sondes)). |

« Jeton » : `Authorization: Bearer <access token>` du fournisseur OIDC. La console web
(`/console/`) est servie hors de `/api/` ([Console web](../observability/console.md)).

Les routes publiques sous `/api/v1` fournissent les informations de connexion
et les clés publiques nécessaires avant le login. Les métriques peuvent
contenir des noms de bases.

**Exposition.** `pyled` sert cette API en HTTP clair (`0.0.0.0:8080` par
défaut) : elle ne doit jamais être joignable directement. En production elle
passe par le reverse proxy qui termine le TLS, et seul celui-ci atteint le
port ; `/metrics` reste sur le réseau interne.

## Validation du token

Le token d'accès est vérifié à chaque requête, hors ligne, avec les clés
publiques du realm (JWKS chargé au démarrage puis mis en cache) :

- signature, expiration (tolérance `leeway_secs`) ;
- `iss` = `pyle.auth.issuer` ;
- `aud` contient `pyle.auth.audience` (`pyle-api`).

Un token absent, mal formé, expiré, signé par une autre clé ou émis pour un
autre service reçoit `401`.

Pour les connexions humaines, `pyled` extrait les champs suivants du jeton.

| Champ | Source dans le token |
|---|---|
| `sub` | `sub` |
| `username` | `username_claim`, puis `preferred_username`, `email` et `sub` |
| `groups` | `groups_claim` (`groups` par défaut) |
| `admin` | rôle client `admin_role` dans `resource_access.<audience>.roles` ou appartenance à `admin_groups` |

Voir le [mappage OIDC](../identity/oidc-scim.md) et les règles distinctes
pour les [identités de jobs](../usage/workloads.md).

## `POST /api/v1/certs/challenge`

Avec [l’attestation TPM](../usage/enterprise.md) activée, envoyer `{}` avec
le jeton de l’utilisateur. Le serveur renvoie `{"challenge":"…"}`, un défi
de 32 octets en base64 standard lié au `sub`, valable 90 secondes.
Une identité non inscrite ou verrouillée reçoit un refus.

## `POST /api/v1/certs`

Avec `device_capable: true` et la [gestion des postes](../usage/devices.md)
active, le premier appel répond `202` avec `{"nonce":"…","sub":"…"}`.
Renvoyer le même CSR à `POST /api/v1/certs/device` avec le champ `device`
construit par le SDK. Le nonce de 32 octets est lié au sujet, valable
90 secondes et à usage unique. La signature Ed25519 couvre le sujet, le
nonce, les métadonnées et le CSR exact selon `DeviceProof::message`.
La première requête utilise le quota de certificats, la seconde le quota
d’API. Un poste en attente ou révoqué reçoit `403`.

Les inventaires renvoient `{"enabled":true,"devices":[…]}`. Les décisions
attendent `{"id":"dev_…","reason":"…"}` avec l’empreinte complète et un
motif de 1 à 500 octets. Une transition impossible ou un identifiant
inconnu renvoie `409`. La console ne peut ni approuver ni révoquer un poste.

Quand `pyle.api.tpm_enrollment` est configuré, inclure le champ
`"attestation":{"attestation":"…","signature":"…"}`. Les deux valeurs sont
en base64 standard et contiennent respectivement le bloc `TPMS_ATTEST` de
`CertifyCreation` et sa signature ECDSA SHA-256 en DER. Une preuve absente,
invalide, expirée ou rejouée entraîne un refus `403`. Sans politique,
omettre ce champ. Le corps historique reste valable.

```json
{ "csr": "-----BEGIN CERTIFICATE REQUEST-----\n…", "ttl_secs": 3600 }
```

- `csr` : PKCS#10 en PEM. Seule sa clé publique est reprise (voir
  [Certificats et CA](certificates.md)) ; la clé privée ne quitte jamais le
  poste de l'utilisateur.
- `ttl_secs` (optionnel) : durée demandée. Elle est plafonnée par
  `pyle.ca.cert_ttl_secs` ; absente, c'est ce plafond qui s'applique.

Réponse `200` :

```json
{
  "certificate": "-----BEGIN CERTIFICATE-----\n…",
  "ca_chain": "-----BEGIN CERTIFICATE-----\n…",
  "serial": "5f0c…",
  "not_after": 1796212800
}
```

`not_after` est en secondes Unix.

| Code | Cas |
|---|---|
| `400` | CSR illisible, signature de CSR invalide, type de clé refusé, `ttl_secs` = 0 |
| `401` | token absent ou invalide |
| `403` | identité verrouillée, ou identité trop volumineuse (plus de 128 groupes) |
| `429` | trop d'émissions pour cette identité ; en-tête `Retry-After` |
| `500` | la signature a échoué (`certificate signing failed`, détail dans les logs) |
| `503` | les verrous ne sont plus connus : la base d'état ne répond pas depuis trop longtemps |

### Limite de débit

Trois budgets bornent l'API : certificats par identité, requêtes par identité
sur les routes d'administration, la liste des bases et les demandes d'accès,
jetons refusés par
adresse. Une fois un budget dépensé, la réponse est `429` avec `Retry-After`.
Réglages, comptage entre instances et cas du répartiteur :
[Limites de débit](../access/rate-limits.md).

### Journal d'audit

Une émission produit sur la cible `pyle::audit` un `cert_issued` avec `sub`,
`username`, `serial`, `not_after`, `client_ip`, et l'`acr` et l'`auth_time` du
token. Un refus pour identité verrouillée ou verrous inconnus produit un
`cert_refused` (`reason`, `sub`, `username`, `client_ip`) ; un `429`, un
`cert_rate_limited` (`sub`, `retry_after_secs`). Les `400` et le `403` d'une
identité trop volumineuse ne laissent pas d'événement. Ni le token ni le CSR
ne sont journalisés.

`client_ip` est l'adresse du pair TCP. Derrière un reverse proxy de confiance,
`pyle.api.trust_forwarded_for: true` fait lire `X-Forwarded-For` ; ne pas
l'activer si `pyled` est joignable directement, l'en-tête serait falsifiable.

Les mêmes événements sont conservés dans la base d'état et se lisent par
`GET /api/v1/admin/audit` ; voir [Audit et observabilité](../observability/audit.md).

## Configuration

Les sections `pyle.auth` (realm, audience, rôle d'administration), `pyle.api`
(adresse du client, limites de débit) et `pyle.ca` sont décrites dans
[Configuration de référence](../deploy/configuration.md#pyleauth--jetons-oidc).

Une identité verrouillée reçoit `403 this identity is locked: <raison>` sur
toutes les routes à jeton, celles d'administration comprises ; si la
base d'état ne répond plus depuis trop longtemps, `503`. Verrous, sessions et
routes `/api/v1/admin/*` : [Révocation](../access/revocation.md).

## Essayer à la main

```sh
token=$(dev/keycloak/token.sh alice | jq -r .access_token)
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/alice.key
openssl req -new -key /tmp/alice.key -subj "/CN=ignored" -out /tmp/alice.csr
jq -n --rawfile csr /tmp/alice.csr '{csr: $csr}' \
  | curl -sS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      --data @- http://localhost:8080/api/v1/certs | jq .
```

Le test `cargo test -p pyle-proxy --test keycloak -- --ignored` rejoue ce
parcours contre le Keycloak de `docker compose`.

## `GET /api/v1/auth`

```json
{ "issuer": "https://sso.example.com/realms/pyle", "client_id": "pyle-cli" }
```

`pyle login --server <url>` commence par cette route : l'utilisateur ne
fournit que l'adresse de `pyled`. `issuer` est `pyle.auth.issuer`,
`client_id` est `pyle.auth.cli_client_id` (client public, `pyle-cli` par
défaut). Rien de secret : la route est publique.

## `GET /api/v1/proxy`

```json
{
  "endpoints": {
    "postgres": { "host": null, "port": 6432, "ca": null },
    "mysql": { "host": "sql.example.com", "port": 6306, "ca": null }
  },
  "host": null, "port": 6432, "ca": null
}
```

`pyle login` conserve les adresses de `pyled` dans le profil. `endpoints`
associe chaque [protocole SQL](../connections/multi-engines.md) à son adresse.
`ssh` est présent quand le bastion est annoncé. Les champs à la racine
reprennent le port PostgreSQL (`port: 0` en son absence).

Pour chaque protocole, `host` vaut `public_host` ou `null` pour l'hôte
de l'API. `port` vaut `public_port`, sinon le port
réellement écouté. `ca` est le contenu de `tls_ca` (la CA du
certificat **serveur**, rien à voir avec `/api/v1/ca`), ou `null` si les clients
doivent s'en remettre au magasin de leur système. Publique : elle ne dit rien
qu'un scan de ports et une poignée de main TLS ne disent déjà.

La CA est donc obtenue par le même canal que le reste du login : en production
l'API de contrôle doit être servie en HTTPS, sans quoi un attaquant sur le
réseau peut substituer cette CA comme il pourrait substituer l'adresse de
Keycloak.

## `GET /api/v1/databases`

Ce que la politique ouvre aux groupes du token, trié par nom de base :

```json
{ "databases": [ {
    "name": "demo",
    "engine": "postgres",
    "protocols": ["postgres"],
    "read_only_roles": ["demo_ro"],
    "roles": ["demo_ro", "demo_rw"],
    "temporary": [ { "role": "demo_rw", "expires_at": 1796301920 } ],
    "requestable": [ { "role": "demo_admin", "max_ttl_secs": 3600 } ],
    "step_up": { "acr": ["2"], "max_auth_age_secs": 3600 }
} ] }
```

`name` est le nom logique du [catalogue](../deploy/databases.md).
`engine` désigne le moteur et `protocols` les ports utilisables. Le champ
facultatif `read_only_roles` liste les rôles disponibles marqués `read_only`.
`roles` liste tout ce qui est utilisable maintenant ; `temporary` dit
lesquels de ces rôles sont tenus pour un temps et jusqu'à quand,
`requestable` ceux qui peuvent être demandés
([Accès temporaire sur demande](../access/access-requests.md)). Les deux sont omis quand ils
sont vides. `step_up` n'est là que si la base demande un niveau
d'authentification (`acr`, les niveaux acceptés) ou un login récent
(`max_auth_age_secs`) : c'est ce que lit `pyle login --step-up`
([Authentification renforcée par base](../access/step-up.md)).

Une base sans rôle utilisable ni rôle à demander n'apparaît pas, et rien n'est dit des hôtes ou
des ports des cibles. La liste vide est une réponse normale (`200`). `401` sans
token valide, `403` si l'identité est verrouillée. La décision est celle du
port PostgreSQL (voir [Politique d'accès](../access/policy.md#autorisation)), à ceci près que les
groupes viennent ici du jeton OIDC et sur le port SQL du certificat.
Les exigences du poste et du niveau d'authentification restent vérifiées à la connexion.

## `GET /api/v1/console`, `GET /api/v1/admin/console`

Les deux routes par lesquelles la [console web](../observability/console.md) démarre ; 404
quand elle est éteinte (`pyle.console.enabled: false`).

- `GET /api/v1/console`, sans jeton : `{"issuer": "…", "client_id":
  "pyle-console"}`, où la page se connecte.
- `GET /api/v1/admin/console`, administrateur : `{"username": "carol",
  "version": "…"}`. Trace `console_opened`, ou `console_refused` avec un 403
  pour qui n'a pas le rôle.

Par défaut, le jeton du client de la console (`azp`) est limité à `GET`,
`HEAD` et `OPTIONS` sous `/api/`. Le champ `permissions` de la réponse
administrateur liste les [actions activées et accordées](../observability/console.md#actions-facultatives).
Il est omis quand la liste est vide. Les contrôles propres à chaque route
restent applicables.

## `GET /api/v1/admin/audit`

Réservé aux administrateurs. La piste d'audit, les événements les plus
récents d'abord ([Audit et observabilité](../observability/audit.md)).

| Paramètre | Sens |
|---|---|
| `user`, `sub`, `event`, `database`, `session` | égalité exacte ; tous facultatifs, combinés par « et » |
| `application` | une partie de l'`application_name` de `pg_session_start`, sans tenir compte de la casse (`pyle-mcp/`, `pyle-cli/run`) ; seuls les événements qui en portent un peuvent répondre ; vide, pas de filtre |
| `since` | à partir de cet instant (secondes Unix) |
| `limit` | 100 par défaut, 1000 au plus |

```json
{
  "persisted": true,
  "events": [
    {
      "at_ms": 1796306531250,
      "instance": "pyled-1",
      "event": "pg_session_end",
      "sub": "8f1c…",
      "username": "alice",
      "session": "3f2a…",
      "database": "app",
      "detail": { "role": "app_ro", "reason": "closed", "duration_ms": 5321,
                  "bytes_from_client": 412, "bytes_to_client": 90211 }
    }
  ]
}
```

`persisted: false` : cette instance ne conserve pas sa piste (pas de base
d'état, ou `pyle.audit.store: false`) ; la réponse ne contient que ses
derniers événements. `503` si la base d'état ne répond pas.

## `GET /api/v1/admin/sessions/{id}/recording`

Réservé aux administrateurs. Un segment de l'enregistrement d'une session
([Enregistrement des sessions](../observability/session-recording.md)) ; `?segment=N`, `0` par
défaut. On lit tout en avançant jusqu'à `segments`, relu à chaque réponse :
l'enregistrement d'une session ouverte grandit.

```json
{
  "session": "8235ee99bb58",
  "segment": 0,
  "segments": 1,
  "lines": [
    { "type": "start", "session": "8235ee99bb58", "username": "alice", "…": "…" },
    { "type": "statement", "seq": 1, "at_ms": 1796289245120, "duration_ms": 3,
      "kind": "query", "statement": "select 1", "status": "ok",
      "tag": "SELECT 1", "rows": 1 },
    { "type": "end", "ended_at_ms": 1796289310000, "reason": "closed",
      "statements": 1, "lost": 0 }
  ]
}
```

`404` : pas d'enregistrement pour cette session, ou pas de tel segment.
`501` : pas d'archive configurée. `503` : l'archive ne répond pas ou refuse.
`500` : un segment qui n'est pas ce que `pyled` écrit. Chaque lecture
laisse un événement `recording_read`.

## Routes Enterprise (MDM, SCIM 2.0, JIT interactif)

| Route | Authentification | Documentation |
|---|---|---|
| `POST /api/v1/mdm/events` | HMAC-SHA256 (`X-Pyle-Signature` + `X-Pyle-Timestamp`) ou Bearer (`pyle.devices.mdm.webhook_secret`) | [MDM macOS, certificats machine et `.pkg`](../usage/macos-mdm.md) |
| `/scim/v2/ServiceProviderConfig`, `/scim/v2/Schemas`, `/scim/v2/ResourceTypes`, `/scim/v2/Users`, `/scim/v2/Groups` | Bearer (`pyle.scim.bearer_token`) | [OIDC générique et SCIM 2.0](../identity/oidc-scim.md) |
| `POST /api/v1/integrations/slack/actions`, `POST /api/v1/integrations/teams/actions` | HMAC Slack `v0=` / secret Teams | [Accès temporaire sur demande](../access/access-requests.md#approbations-interactives-slack-et-microsoft-teams) |
| `GET`, `POST /api/v1/admin/external-identities`, `DELETE …/external-identities/{provider}/{tenant_id}/{external_user_id}` | administrateur | [Accès temporaire sur demande](../access/access-requests.md#approbations-interactives-slack-et-microsoft-teams) |

## `GET /healthz`, `GET /readyz`

Sans authentification. `/healthz` répond `200` tant que le processus tourne.
`/readyz` répond `200` ou `503` avec l'état de la base d'état et de
Keycloak ; voir [Audit et observabilité](../observability/audit.md#sondes).
