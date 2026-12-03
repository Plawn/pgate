# Le port PostgreSQL

`pgated` écoute le protocole PostgreSQL sur `pgate.listener.listen` (6432 par
défaut). Un client s'y authentifie avec le certificat court obtenu par
`pgate login` : aucun mot de passe ne circule côté client.

État : terminaison TLS, lecture du startup et identité, puis connexion
à la base cible sous le rôle accordé et relais transparent, catalogue
et politique *groupes → (base, rôle)* rechargeable à chaud.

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
| Identité verrouillée | `28000` | `this identity is locked` (+ raison) |
| Base d'état injoignable depuis plus de `max_staleness_secs` | `57P03` | `pgate cannot check revocations right now, try again later` |
| Limite de sessions atteinte | `53300` | `pgate has reached its session limit, try again later` |
| Startup malformé | `08P01` | selon le défaut |
| Protocole autre que 3.x | `0A000` | `unsupported frontend protocol …` |

Chaque refus et chaque authentification réussie produit une ligne d'audit
(cible de log `pgate::audit`, événements `pg_auth_failed` avec `reason`, et
`pg_authenticated` avec `sub`, `username`, `serial`, `database`, `role`,
`peer`).

## Autorisation

Refus par défaut. Une connexion passe si une règle de la politique nomme un
groupe de l'utilisateur (comparaison exacte), la base demandée et le rôle
demandé. Sinon, une seule réponse, que la base n'existe pas, que le rôle
n'existe pas ou que la politique refuse :

```text
FATAL 28000: alice is not allowed to connect to database "demo" as role "demo_rw"
HINT:  Roles you may use on "demo": demo_ro.
```

Le `HINT` ne cite que les rôles que cette identité peut prendre sur cette
base ; s'il n'y en a aucun, il renvoie à `pgate db ls` et ne dit rien de la
base. La base cible n'est pas contactée, et l'audit reçoit `pg_access_denied`.
Être admin de pgate n'ouvre aucune base.

Le port PostgreSQL (`Policy::authorize`) et `GET /api/v1/databases`
(`Policy::accesses`, donc `pgate db ls`) lisent les règles par la même
fonction : ce que la liste montre est ce que la connexion accepte, et un test
le vérifie pour toutes les combinaisons de groupes.

### Rôle par défaut

Un client qui ne nomme pas de rôle envoie un nom d'utilisateur : `psql` celui
du compte local, `pgate` celui du certificat. Quand le `user` du startup est le
nom d'utilisateur de l'identité **et** que la politique ne lui donne qu'un seul
rôle sur la base, c'est ce rôle qui est pris. Avec plusieurs rôles, la
connexion est refusée et le `HINT` les liste : rien n'est deviné.

### Écrire la politique

```yaml
pgate:
  policy:
    file: /etc/pgate/policy.yaml     # optionnel, relu sur SIGHUP
    rules:                           # fixes pour la vie du processus
      - group: db-app-read
        database: demo
        roles: [demo_ro]
```

Le fichier a la même forme (une liste `rules:`) ; ses règles s'ajoutent à
celles de la configuration. Au chargement, tout est vérifié et toutes les
erreurs sont rapportées ensemble : base absente de `pgate.databases`, rôle non
déclaré dans `pgate.databases.<base>.roles`, groupe vide, liste de rôles vide,
couple (groupe, base) répété. `pgated` ne démarre pas sur une politique
invalide.

### Rechargement à chaud

```sh
kill -HUP "$(pgrep -x pgated)"
```

relit `pgate.policy.file` et remplace les règles d'un bloc. Un fichier
illisible ou invalide ne change rien : la politique précédente reste en place
et l'audit reçoit `policy_reload_failed` avec la raison (`policy_reloaded` et
le nombre de règles sinon). Les sessions ouvertes ne sont pas touchées : la
politique n'est consultée qu'à la connexion. Le catalogue
(`pgate.databases`) et les règles écrites dans la configuration ne sont lus
qu'au démarrage.

### Côté base cible

`pgated` se connecte sous des rôles partagés ; ce qu'ils peuvent faire se règle
dans PostgreSQL, pas dans pgate. Exemple pour une lecture seule et une
lecture-écriture (voir aussi `dev/postgres-target/init/01-demo.sql`) :

```sql
CREATE ROLE app_read  LOGIN PASSWORD '…';
CREATE ROLE app_write LOGIN PASSWORD '…';
REVOKE ALL ON DATABASE app FROM PUBLIC;
GRANT CONNECT ON DATABASE app TO app_read, app_write;
GRANT USAGE ON SCHEMA public TO app_read, app_write;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_read, app_write;
GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_write;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO app_read, app_write;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT INSERT, UPDATE, DELETE ON TABLES TO app_write;
```

Dans `pg_hba.conf`, n'acceptez ces rôles que depuis l'adresse de `pgated`
(`hostssl app app_read,app_write <ip de pgated>/32 scram-sha-256`) : sans cela
le mot de passe partagé suffit à contourner le proxy.

## Plusieurs bases

Il n'y a qu'un port PostgreSQL, quel que soit le nombre de bases : c'est le
paramètre `database` du message de démarrage qui choisit la cible, parmi les
clés de `pgate.databases`. Chaque entrée a son hôte, son `dbname`, sa CA et
ses rôles ; deux entrées peuvent pointer vers le même serveur.

```yaml
pgate:
  databases:
    demo:    { host: pg-app.internal, tls_ca: /etc/pgate/app-ca.crt, roles: { demo_ro: { password: … } } }
    billing: { host: pg-fin.internal, tls_ca: /etc/pgate/fin-ca.crt, roles: { billing_ro: { password: … } } }
  policy:
    rules:
      - { group: db-app-read, database: demo,    roles: [demo_ro] }
      - { group: finance,     database: billing, roles: [billing_ro] }
```

Le certificat de `pgate login` porte l'identité et les groupes, pas une base :
le même sert pour toutes, et l'autorisation est rejouée à chaque connexion,
base par base. Un utilisateur des deux groupes voit les deux bases dans
`pgate db ls` et ouvre autant de sessions qu'il veut, en parallèle :

```sh
pgate db connect demo                 # un psql par base
pgate db proxy demo    --port 5433    # un tunnel par base, ports locaux distincts
pgate db proxy billing --port 5434
```

Un client qui présente lui-même le certificat (voir
[Se connecter à la main](#se-connecter-à-la-main)) garde le même hôte et le
même port et ne change que `dbname`. Une session reste liée à sa base : comme
avec PostgreSQL en direct, passer de l'une à l'autre ouvre une nouvelle
connexion (`\c billing` dans `psql` refait tout le parcours, autorisation
comprise).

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
  certificat sans toucher au relais.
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

Avec plusieurs instances derrière un répartiteur, le `CancelRequest` ouvre une
connexion à part, qui n'arrive pas forcément sur l'instance de la session.
Celle qui ne connaît pas la clé l'annonce sur la base d'état (`NOTIFY
pgate_cancel`) ; l'instance qui tient la session la reconnaît et rejoue
l'annulation. Sans base d'état il n'y a qu'une instance, et rien à annoncer.
Au plus 16 annonces sont en cours à la fois : ces connexions ne sont pas
authentifiées, le surplus est abandonné plutôt que reporté sur la base d'état.

### Fin de session

Quand un côté ferme, l'autre est fermé aussitôt et la clé d'annulation est
oubliée : il n'y a pas d'état à demi ouvert, une session dont la cible est
partie ne garde pas sa place même si le client ne dit rien.

À l'arrêt de `pgated` (`SIGTERM`), le port n'accepte plus de connexion et les
poignées de main en cours sont abandonnées ; les sessions ouvertes continuent
pendant `drain_timeout_secs`, et restent révocables et annulables pendant ce
temps. Celles qui sont encore là à l'échéance reçoivent
`FATAL 57P01 this pgate instance is shutting down` (un client qui se
reconnecte arrive sur une autre instance) puis sont fermées des deux côtés ;
`shutdown_timeout_secs` borne cette fermeture. Le processus se termine dès que
la dernière session est partie, sans attendre l'échéance.

Une session est aussi fermée, avec une erreur `57P01`, quand son identité est
verrouillée, quand un administrateur la ferme, ou quand son certificat expire :
voir [`revocation.md`](revocation.md).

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
`pg_session_start` (avec le rôle accordé et `group`, le groupe dont la règle
l'a ouvert) suivi de `pg_session_end` (`reason` : `closed`,
`connection_lost`, `shutdown`, `revoked`, `killed` ou `certificate_expired` ;
octets dans chaque sens ; durée).

### Configuration (`pgate.databases.<nom>`)

| Clé | Défaut | Rôle |
|---|---|---|
| `host`, `port` | —, 5432 | Adresse de la cible. |
| `dbname` | le nom de l'entrée | Base sur la cible. |
| `tls` | `verify-full` | `verify-full` ou `disable`. |
| `tls_ca` | — | Bundle PEM des CA de la cible ; obligatoire en `verify-full`. |
| `auth` | `scram` | `scram`, ou `cert` : certificat signé par `pgated` à chaque session, sans mot de passe ([`upstream-cert-auth.md`](upstream-cert-auth.md)). |
| `roles.<rôle>.password` | — | Mot de passe SCRAM du rôle partagé (`auth: scram`). |
| `connect_timeout_secs` | 10 | Budget pour joindre la cible et s'y authentifier. |

## Configuration (`pgate.listener`)

| Clé | Défaut | Rôle |
|---|---|---|
| `listen` | `0.0.0.0:6432` | Adresse d'écoute (`PGATE_PG_LISTEN`). |
| `tls_cert`, `tls_key` | — (obligatoires) | Certificat serveur (chaîne PEM, feuille en premier) et sa clé (`PGATE_PG_TLS_CERT`, `PGATE_PG_TLS_KEY`). `pgated` refuse de démarrer sans. |
| `tls_ca` | — | CA (PEM) à laquelle remonte `tls_cert` (`PGATE_PG_TLS_CA`). Distribuée aux clients par `GET /api/v1/proxy` : c'est avec elle que `pgate db connect` et le tunnel vérifient le port. À laisser vide quand le certificat vient d'une CA publique : les clients utilisent alors le magasin de leur système. |
| `public_host`, `public_port` | hôte de l'API, port de `listen` | Adresse à laquelle les clients atteignent le port, si ce n'est pas celle-là (autre nom DNS, répartiteur TCP ; `PGATE_PG_PUBLIC_HOST`). |
| `max_sessions` | 512 | Sessions authentifiées simultanées ; au-delà, erreur `53300`. |
| `handshake_timeout_secs` | 10 | Budget du accept jusqu'à la fin de l'authentification ; dépassé, la connexion est fermée. |
| `proxy_protocol` | `false` | `true` derrière un répartiteur TCP qui envoie le PROXY protocol (v1 ou v2) : l'adresse du client dans l'audit est celle de l'en-tête, pas celle du répartiteur (`PGATE_PG_PROXY_PROTOCOL`). L'en-tête devient **obligatoire** et il est cru tel quel : le port ne doit alors être joignable que par le répartiteur. Voir [`deployment.md`](deployment.md). |
| `drain_timeout_secs` | 30 | À l'arrêt, temps laissé aux sessions ouvertes pour finir avant d'être fermées (`PGATE_PG_DRAIN_TIMEOUT_SECS`). `0` : fermées aussitôt. |
| `shutdown_timeout_secs` | 5 | Après ce délai, temps laissé aux sessions pour se fermer avant d'être abandonnées. |

Le certificat serveur vient de n'importe quelle PKI (ACME, CA d'entreprise) et
n'a aucun lien avec la CA des certificats utilisateurs. En développement,
`dev/gen-certs.sh` en crée un auto-signé (`dev/certs/pgated.{crt,key}`, SAN
`localhost`, `127.0.0.1`, `::1`).

En plus des `max_sessions` sessions, 64 connexions peuvent être en cours de
handshake (ou en train de recevoir leur refus) ; au-delà, la connexion TCP est
fermée sans message.

## Se connecter à la main

`pgate db connect`, `pgate db env` et `pgate db proxy` le font tout seuls (voir
[`cli.md`](cli.md#ouvrir-une-base)). Ce qu'ils font, avec les fichiers écrits
par `pgate login` (`~/.pgate/profiles/<profil>/`) :

```sh
psql "host=localhost port=6432 dbname=demo user=demo_ro sslmode=verify-full \
      sslrootcert=$HOME/.pgate/profiles/localhost-8080/server-ca.pem \
      sslcert=$HOME/.pgate/profiles/localhost-8080/cert.pem \
      sslkey=$HOME/.pgate/profiles/localhost-8080/key.pem"
```

`sslrootcert` vérifie le **serveur** : `server-ca.pem` est la CA annoncée par
`pgate.listener.tls_ca`. `ca.pem` du profil est la CA des certificats
utilisateurs et ne sert pas ici.

Le tunnel de `pgate db proxy` est un client comme un autre pour `pgated` : il
demande TLS (`SSLRequest`), présente le certificat de l'utilisateur, et envoie
le message de démarrage du client local en y fixant `user` et `database`. Une
demande d'annulation locale est rejouée sur une connexion TLS à part.

## Limites connues

- Seul le fichier de politique se recharge à chaud ; ajouter une base au
  catalogue demande un redémarrage.
- Un changement de politique ou de groupes ne coupe pas les sessions déjà
  ouvertes, et les groupes sont ceux du certificat : un retrait dans Keycloak
  prend effet au prochain certificat (8 h au plus).
- Les mots de passe des rôles sont lus au démarrage : une rotation demande un
  redémarrage.
- Le PID que la cible met dans ses notifications (`NOTIFY`) et que renvoie
  `pg_backend_pid()` est le sien, pas celui annoncé au client.
- Pas d'authentification par certificat vers la cible, ni de pooling.
- Pas de révocation par numéro de série avant expiration : seul le verrou
  d'identité s'applique ([`revocation.md`](revocation.md)).
- La limite de connexions en handshake est globale, pas par adresse source.
