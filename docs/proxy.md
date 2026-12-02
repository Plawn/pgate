# Le port PostgreSQL

`pgated` écoute le protocole PostgreSQL sur `pgate.listener.listen` (6432 par
défaut). Un client s'y authentifie avec le certificat court obtenu par
`pgate login` : aucun mot de passe ne circule côté client.

État : terminaison TLS, lecture du startup et identité (#1582), puis connexion
à la base cible sous le rôle demandé et relais transparent (#1583). La
politique *groupes → (base, rôle)* est appliquée ; `pgate db ls` et le reste de
#1584 viennent ensuite.

## Déroulé d'une connexion

```text
accept TCP
  ├─ 1er octet 0x16 ──────────────► TLS direct (ALPN « postgresql » obligatoire)
  ├─ SSLRequest ── réponse « S » ─► TLS
  ├─ GSSENCRequest ── « N » ──────► (une fois) retour au début
  ├─ CancelRequest ───────────────► traduit vers la base cible, sans authentification
  └─ StartupMessage en clair ─────► refus : TLS obligatoire
TLS ─► StartupMessage ─► certificat client ─► identité ─► autorisation
    ─► connexion à la cible (TLS, SCRAM) ─► relais ─► fermeture
```

- TLS 1.2 ou 1.3 (rustls). Les deux négociations de PostgreSQL sont acceptées :
  la classique (`SSLRequest`) et la directe de PostgreSQL 17
  (`sslnegotiation=direct`).
- Après `SSLRequest`, `pgated` ne lit que les 8 octets de la demande : rien de
  ce qu'un attaquant injecterait en clair avant le handshake n'est interprété
  dans la session chiffrée.
- Le startup donne le rôle PostgreSQL (`user`) et la base (`database`, par
  défaut le rôle) demandés. Ce ne sont que des **demandes** : l'identité vient
  du certificat, jamais du startup.
- Une fois le certificat vérifié, la session porte
  `{ identity { sub, username, groups, is_admin }, cert_serial, cert_not_after, startup, peer }`
  (`pg::session::ClientSession`), l'entrée de l'étape d'autorisation.

## Vérification du certificat client

Le handshake TLS **demande** un certificat client et vérifie que le client en
détient la clé privée, mais ne le juge pas : la vérification contre les CA
utilisateurs (`pgate.ca`, chaîne, dates, usage `clientAuth`, voir
[`certificates.md`](certificates.md)) a lieu juste après, avant tout autre
traitement. Ainsi un refus est une `ErrorResponse` PostgreSQL que `psql`
affiche, et non une alerte TLS illisible.

| Cas | SQLSTATE | Message |
|---|---|---|
| Connexion en clair | `28000` | `pgate only accepts TLS connections with a client certificate` |
| Pas de certificat client | `28000` | `a client certificate is required` |
| Certificat expiré | `28000` | `your pgate certificate has expired` (indice : `pgate login`) |
| Certificat pas encore valide | `28000` | `your pgate certificate is not valid yet` |
| Certificat d'une autre CA | `28000` | `the client certificate was not issued by this pgate` |
| Certificat invalide (pas un certificat utilisateur) | `28000` | `the client certificate is not a valid pgate certificate` |
| Identité verrouillée | `28000` | `this identity is locked` |
| Limite de sessions atteinte | `53300` | `pgate has reached its session limit, try again later` |
| Startup malformé | `08P01` | selon le défaut |
| Protocole autre que 3.x | `0A000` | `unsupported frontend protocol …` |

Chaque refus et chaque authentification réussie produit une ligne d'audit
(cible de log `pgate::audit`, événements `pg_auth_failed` avec `reason`, et
`pg_authenticated` avec `sub`, `username`, `serial`, `database`, `role`,
`peer`).

## Autorisation

Refus par défaut. Une connexion passe si une règle de `pgate.policy.rules`
nomme un groupe de l'utilisateur, la base demandée et le rôle demandé, et si ce
rôle est déclaré dans `pgate.databases.<base>.roles`. Sinon, une seule réponse,
que la base n'existe pas, que le rôle n'existe pas ou que la politique refuse :

```text
FATAL 28000: alice is not allowed to connect to database "demo" as role "demo_rw"
```

La base cible n'est pas contactée, et l'audit reçoit `pg_access_denied`. Être
admin de pgate n'ouvre aucune base.

## Connexion à la base cible

`pgated` ouvre **une connexion à la cible par session cliente** (pas de
pooling), sous le rôle PostgreSQL accordé :

- **TLS** (`tls: verify-full`, le défaut) : `SSLRequest`, puis vérification du
  certificat de la cible contre `tls_ca` et du nom d'hôte contre `host`.
  `tls_ca` est obligatoire dans ce mode : sans lui `pgated` refuse de démarrer.
  `tls: disable` n'a de sens que pour une base sur la même machine.
- **Authentification** : SCRAM-SHA-256 avec le mot de passe du rôle
  (`roles.<rôle>.password`, à fournir par variable d'environnement ou secret
  monté). Une cible qui demande le mot de passe en clair ou en MD5 est
  refusée : `pgated` ne l'envoie pas. Le mécanisme est derrière
  `pg::upstream::UpstreamAuth`, pour accueillir l'authentification par
  certificat (#1591) sans toucher au relais.
- **Startup** : `user` est le rôle accordé, `database` le `dbname` de la cible
  (par défaut le nom de l'entrée) ; les autres paramètres du client
  (`application_name`, `options`, `client_encoding`…) sont transmis tels
  quels, dans la version de protocole du client.
- Le tout dans `connect_timeout_secs` (10 s par défaut).

Le client reçoit ensuite `AuthenticationOk`, les `ParameterStatus` de la cible,
un `BackendKeyData` **propre au proxy** et `ReadyForQuery`. À partir de là
`pgated` ne lit plus le protocole : les octets passent dans les deux sens sans
être modifiés ni mis en tampon au-delà d'un bloc, donc requêtes simples et
étendues, `COPY`, `LISTEN`/`NOTIFY` et gros résultats fonctionnent comme en
direct.

### Annulation (Ctrl+C)

Le client ne voit jamais la clé d'annulation de la cible. `pgated` lui en donne
une à lui (PID et secret aléatoires) et garde la correspondance le temps de la
session. Un `CancelRequest` — en clair ou dans TLS, sans certificat, comme le
fait libpq — portant cette clé est rejoué vers la cible avec la vraie ; toute
autre clé est ignorée en silence.

### Fin de session

Quand un côté ferme, l'autre est fermé aussitôt et la clé d'annulation est
oubliée. À l'arrêt de `pgated`, les sessions ouvertes sont fermées des deux
côtés sans attendre la fin des requêtes en cours.

### Ce que le client voit en cas d'échec

| Situation | Erreur renvoyée |
|---|---|
| Cible injoignable, TLS invalide, délai dépassé | `08006` `pgate could not reach database "demo"` |
| La cible refuse les identifiants de `pgated` (mot de passe faux, `pg_hba`, méthode non gérée) | `08004` `pgate could not log in to database "demo" as role "demo_ro"` |
| La cible refuse la session après l'authentification (trop de connexions, base absente…) | l'erreur de la cible, telle quelle |

Dans les deux premiers cas le détail (adresse, message de la cible) va dans les
logs de `pgated` (`pg_upstream_failed`), jamais au client.

### Audit

`pg_authenticated`, puis `pg_access_denied`, `pg_upstream_failed`, ou
`pg_session_start` suivi de `pg_session_end` (`reason` : `closed`,
`connection_lost` ou `shutdown` ; octets dans chaque sens ; durée).

### Configuration (`pgate.databases.<nom>`)

| Clé | Défaut | Rôle |
|---|---|---|
| `host`, `port` | —, 5432 | Adresse de la cible. |
| `dbname` | le nom de l'entrée | Base sur la cible. |
| `tls` | `verify-full` | `verify-full` ou `disable`. |
| `tls_ca` | — | Bundle PEM des CA de la cible ; obligatoire en `verify-full`. |
| `roles.<rôle>.password` | — | Mot de passe SCRAM du rôle partagé. |
| `connect_timeout_secs` | 10 | Budget pour joindre la cible et s'y authentifier. |

## Configuration (`pgate.listener`)

| Clé | Défaut | Rôle |
|---|---|---|
| `listen` | `0.0.0.0:6432` | Adresse d'écoute (`PGATE_PG_LISTEN`). |
| `tls_cert`, `tls_key` | — (obligatoires) | Certificat serveur (chaîne PEM, feuille en premier) et sa clé (`PGATE_PG_TLS_CERT`, `PGATE_PG_TLS_KEY`). `pgated` refuse de démarrer sans. |
| `max_sessions` | 512 | Sessions authentifiées simultanées ; au-delà, erreur `53300`. |
| `handshake_timeout_secs` | 10 | Budget du accept jusqu'à la fin de l'authentification ; dépassé, la connexion est fermée. |
| `shutdown_timeout_secs` | 5 | Délai laissé aux sessions ouvertes à l'arrêt. |

Le certificat serveur vient de n'importe quelle PKI (ACME, CA d'entreprise) et
n'a aucun lien avec la CA des certificats utilisateurs. En développement,
`dev/gen-certs.sh` en crée un auto-signé (`dev/certs/pgated.{crt,key}`, SAN
`localhost`, `127.0.0.1`, `::1`).

En plus des `max_sessions` sessions, 64 connexions peuvent être en cours de
handshake (ou en train de recevoir leur refus) ; au-delà, la connexion TCP est
fermée sans message.

## Se connecter à la main

`pgate db connect` (#1585) fera ceci tout seul. En attendant, avec les fichiers
écrits par `pgate login` (`~/.pgate/profiles/<profil>/`) :

```sh
psql "host=localhost port=6432 dbname=demo user=demo_ro sslmode=verify-full \
      sslrootcert=dev/certs/pgated.crt \
      sslcert=$HOME/.pgate/profiles/localhost-8080/cert.pem \
      sslkey=$HOME/.pgate/profiles/localhost-8080/key.pem"
```

`sslrootcert` vérifie le **serveur** (le certificat de `pgated`, ou la CA qui
l'a signé) ; `ca.pem` du profil est la CA des certificats utilisateurs et ne
sert pas ici.

## Limites connues

- Les clés d'annulation vivent dans la mémoire d'une instance : avec plusieurs
  `pgated` derrière un répartiteur, un `CancelRequest` qui arrive sur une autre
  instance est ignoré et la requête continue.
- Les mots de passe des rôles sont lus au démarrage : une rotation demande un
  redémarrage.
- Le PID que la cible met dans ses notifications (`NOTIFY`) et que renvoie
  `pg_backend_pid()` est le sien, pas celui annoncé au client.
- Pas d'authentification par certificat vers la cible (#1591), ni de pooling.
- Pas de révocation par numéro de série avant expiration : seul le verrou
  d'identité s'applique (#1586).
- La limite de connexions en handshake est globale, pas par adresse source.
