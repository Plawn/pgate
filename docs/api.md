# API de contrôle

`pgated` expose une API HTTP (port 8080 par défaut) à côté du port PostgreSQL.
La CLI s'en sert pour échanger un token Keycloak contre un certificat client
de courte durée.

| Route | Authentification | Rôle |
|---|---|---|
| `POST /api/v1/certs` | `Authorization: Bearer <access token>` | Signe un CSR pour l'identité du token. |
| `GET /api/v1/databases` | `Authorization: Bearer <access token>` | Bases et rôles ouverts à l'identité du token. |
| `/api/v1/admin/*` | token d'un administrateur (`pgate-admin`) | Verrous et sessions : [`revocation.md`](revocation.md). |
| `GET /api/v1/ca` | aucune | Certificats des CA utilisateurs acceptées (PEM). |
| `GET /api/v1/auth` | aucune | Où la CLI doit se connecter : `{ "issuer", "client_id" }`. |
| `GET /api/v1/info` | aucune | Nom et version du service. |
| `GET /health`, `GET /metrics` | aucune | Sonde et métriques Prometheus. |

Les routes sans authentification ne servent que ce qu'un client doit savoir
avant d'avoir un jeton (où se connecter, quelles CA accepter) ; aucune ne
révèle une base, un rôle ou une identité.

**Exposition.** `pgated` sert cette API en HTTP clair (`0.0.0.0:8080` par
défaut) : elle ne doit jamais être joignable directement. En production elle
passe par le reverse proxy qui termine le TLS, et seul celui-ci atteint le
port ; `/metrics` reste sur le réseau interne.

## Validation du token

Le token d'accès est vérifié à chaque requête, hors ligne, avec les clés
publiques du realm (JWKS chargé au démarrage puis mis en cache) :

- signature, expiration (tolérance `leeway_secs`) ;
- `iss` = `pgate.auth.issuer` ;
- `aud` contient `pgate.auth.audience` (`pgate-api`).

Un token absent, mal formé, expiré, signé par une autre clé ou émis pour un
autre service reçoit `401`.

L'identité portée par le certificat vient **uniquement** du token :

| Champ | Source dans le token |
|---|---|
| `sub` | `sub` |
| `username` | `preferred_username` (à défaut `sub`) |
| `groups` | claim `groups` |
| `admin` | rôle `pgate-admin` dans `resource_access.pgate-api.roles` |

Les rôles de realm ou d'un autre client ne donnent pas le droit admin.

## `POST /api/v1/certs`

```json
{ "csr": "-----BEGIN CERTIFICATE REQUEST-----\n…", "ttl_secs": 3600 }
```

- `csr` : PKCS#10 en PEM. Seule sa clé publique est reprise (voir
  [`certificates.md`](certificates.md)) ; la clé privée ne quitte jamais le
  poste de l'utilisateur.
- `ttl_secs` (optionnel) : durée demandée. Elle est plafonnée par
  `pgate.ca.cert_ttl_secs` ; absente, c'est ce plafond qui s'applique.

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

### Limite de débit

Trois budgets, chacun `max` par fenêtre de `window_secs` secondes (`max: 0`
désactive) ; une fois dépensé, `429` avec `Retry-After` :

| réglage | compté par | sur | défaut |
|---|---|---|---|
| `pgate.api.cert_rate_limit` | identité (`sub`) | `POST /api/v1/certs` | 10 / 60 s |
| `pgate.api.rate_limit` | identité (`sub`) | `/api/v1/admin/*` et `GET /api/v1/databases` | 300 / 60 s |
| `pgate.api.auth_failure_rate_limit` | adresse du client | les jetons refusés (`401`) sur `/api/` | 30 / 60 s |

Avec une base d'état, les fenêtres y sont comptées : la limite vaut pour
l'ensemble des instances. Sans base d'état, ou tant qu'elle est injoignable,
chaque instance compte en mémoire.

Une adresse qui a dépensé son budget de jetons refusés reçoit `429` sur tout
`/api/` jusqu'à la fin de sa fenêtre, même avec un bon jeton : ses jetons ne
sont plus examinés. L'adresse est celle de la connexion, ou la première de
`X-Forwarded-For` si `api.trust_forwarded_for` est activé — à activer
derrière un répartiteur, sans quoi tous les clients partagent son adresse.
Une instance apprend qu'une adresse est bloquée en comptant un de ses
échecs : avec *n* instances, une adresse obtient au plus `max` + *n* refus
par fenêtre.

### Journal d'audit

Chaque émission et chaque refus produit une ligne de log sur la cible
`pgate::audit` (`event` = `cert_issued` ou `cert_refused`) avec `sub`,
`username`, `serial`, `not_after` et `client_ip`. Ni le token ni le CSR ne sont
journalisés.

`client_ip` est l'adresse du pair TCP. Derrière un reverse proxy de confiance,
`pgate.api.trust_forwarded_for: true` fait lire `X-Forwarded-For` ; ne pas
l'activer si `pgated` est joignable directement, l'en-tête serait falsifiable.

Les mêmes événements sont conservés dans la base d'état et se lisent par
`GET /api/v1/admin/audit` ; voir [`audit.md`](audit.md).

## Configuration

| Clé (`pgate.…`) | Variable | Défaut | |
|---|---|---|---|
| `auth.issuer` | `PGATE_AUTH_ISSUER` | `http://localhost:8081/realms/pgate` | URL du realm ; doit égaler `iss`. |
| `auth.jwks_url` | `PGATE_AUTH_JWKS_URL` | `<issuer>/protocol/openid-connect/certs` | À surcharger si `pgated` joint Keycloak par une autre adresse. |
| `auth.audience` | — | `pgate-api` | Audience exigée, et client qui porte le rôle admin. |
| `auth.admin_role` | — | `pgate-admin` | |
| `auth.leeway_secs` | — | `30` | Tolérance d'horloge. |
| `auth.allow_insecure_jwks_url` | — | `false` | `true` dans le fichier de dev (Keycloak en HTTP). **Jamais en production.** |
| `api.trust_forwarded_for` | — | `false` | |
| `api.cert_rate_limit.max` / `.window_secs` | — | `10` / `60` | |
| `api.rate_limit.max` / `.window_secs` | — | `300` / `60` | |
| `api.auth_failure_rate_limit.max` / `.window_secs` | — | `30` / `60` | |
| `ca.cert`, `ca.key` | `PGATE_CA_CERT`, `PGATE_CA_KEY` | `../../dev/certs/user-ca.{crt,key}` | CA qui signe ; `pgated` refuse de démarrer sans elle. |

Une identité verrouillée reçoit `403 this identity is locked: <raison>` sur
toutes les routes à jeton, celles d'administration comprises ; si la
base d'état ne répond plus depuis trop longtemps, `503`. Verrous, sessions et
routes `/api/v1/admin/*` : [`revocation.md`](revocation.md).

## Essayer à la main

```sh
token=$(dev/keycloak/token.sh alice | jq -r .access_token)
openssl ecparam -name prime256v1 -genkey -noout -out /tmp/alice.key
openssl req -new -key /tmp/alice.key -subj "/CN=ignored" -out /tmp/alice.csr
jq -n --rawfile csr /tmp/alice.csr '{csr: $csr}' \
  | curl -sS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      --data @- http://localhost:8080/api/v1/certs | jq .
```

Le test `cargo test -p pgate-proxy --test keycloak -- --ignored` rejoue ce
parcours contre le Keycloak de `docker compose`.

## `GET /api/v1/auth`

```json
{ "issuer": "https://sso.example.com/realms/pgate", "client_id": "pgate-cli" }
```

`pgate login --server <url>` commence par cette route : l'utilisateur ne
fournit que l'adresse de `pgated`. `issuer` est `pgate.auth.issuer`,
`client_id` est `pgate.auth.cli_client_id` (client public, `pgate-cli` par
défaut). Rien de secret : la route est publique.

## `GET /api/v1/proxy`

```json
{ "host": null, "port": 6432, "ca": "-----BEGIN CERTIFICATE-----\n…" }
```

Où est le port PostgreSQL et comment le vérifier ; `pgate login` enregistre la
réponse dans le profil. `host` vaut `pgate.listener.public_host`, ou `null`
quand c'est l'hôte de cette API. `port` vaut `public_port`, sinon le port
réellement écouté. `ca` est le contenu de `pgate.listener.tls_ca` (la CA du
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
{ "databases": [ { "name": "demo", "roles": ["demo_ro", "demo_rw"] } ] }
```

Une base sans rôle utilisable n'apparaît pas, et rien n'est dit des hôtes ou
des ports des cibles. La liste vide est une réponse normale (`200`). `401` sans
token valide, `403` si l'identité est verrouillée. La décision est celle du
port PostgreSQL (voir [`proxy.md`](proxy.md#autorisation)), à ceci près que les
groupes viennent ici du token, donc de Keycloak à l'instant, et là-bas du
certificat.

## `GET /api/v1/admin/audit`

Réservé au rôle `pgate-admin`. La piste d'audit, les événements les plus
récents d'abord ([`audit.md`](audit.md)).

| Paramètre | Sens |
|---|---|
| `user`, `sub`, `event`, `database`, `session` | égalité exacte ; tous facultatifs, combinés par « et » |
| `since` | à partir de cet instant (secondes Unix) |
| `limit` | 100 par défaut, 1000 au plus |

```json
{
  "persisted": true,
  "events": [
    {
      "at_ms": 1796306531250,
      "instance": "pgated-1",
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
d'état, ou `pgate.audit.store: false`) ; la réponse ne contient que ses
derniers événements. `503` si la base d'état ne répond pas.

## `GET /healthz`, `GET /readyz`

Sans authentification. `/healthz` répond `200` tant que le processus tourne.
`/readyz` répond `200` ou `503` avec l'état de la base d'état et de
Keycloak ; voir [`audit.md`](audit.md#sondes).
