# Le port PostgreSQL

`pgated` écoute le protocole PostgreSQL sur `pgate.listener.listen` (6432 par
défaut). Un client s'y authentifie avec le certificat court obtenu par
`pgate login` : aucun mot de passe ne circule côté client.

Cette page suit une connexion, de l'accept TCP au relais. La politique
d'accès est dans [Politique d'accès](../access/policy.md), les clés de configuration dans
[Configuration de référence](../deploy/configuration.md).

## Déroulé d'une connexion

```text
accept TCP
  ├─ 1er octet 0x16 ──────────────► TLS direct (ALPN « postgresql » obligatoire)
  ├─ SSLRequest ── réponse « S » ─► TLS
  ├─ GSSENCRequest ── « N » ──────► (une fois) retour au début
  ├─ CancelRequest ───────────────► traduit vers la base cible, sans authentification
  └─ StartupMessage en clair ─────► refus : TLS obligatoire
TLS ─► StartupMessage ─► certificat client ─► identité ─► autorisation
    ─► connexion à la cible (TLS, SCRAM ou certificat) ─► relais ─► fermeture
```

- TLS 1.2 ou 1.3 (rustls). Les deux négociations de PostgreSQL sont acceptées :
  la classique (`SSLRequest`) et la directe de PostgreSQL 17
  (`sslnegotiation=direct`).
- L'échange de clés hybride post-quantique `X25519MLKEM768` est préféré, avec
  repli sur les groupes classiques ; `tls_key_exchange` l'impose ou l'écarte
  ([Échange de clés post-quantique](../connections/post-quantum.md)).
- Après `SSLRequest`, `pgated` ne lit que les 8 octets de la demande : rien de
  ce qu'un attaquant injecterait en clair avant le handshake n'est interprété
  dans la session chiffrée.
- Le startup donne le rôle PostgreSQL (`user`) et la base (`database`, par
  défaut le rôle) demandés. Ce ne sont que des **demandes** : l'identité vient
  du certificat, jamais du startup.
- Une fois le certificat vérifié, la session porte
  `{ identity { sub, username, groups, is_admin }, cert_serial, cert_issued_at, cert_not_after, startup, peer }`
  (`pg::session::ClientSession`), l'entrée de l'étape d'autorisation.

## Vérification du certificat client

Le handshake TLS **demande** un certificat client et vérifie que le client en
détient la clé privée, mais ne le juge pas : la vérification contre les CA
utilisateurs (`pgate.ca`, chaîne, dates, usage `clientAuth`, voir
[Certificats et CA](certificates.md)) a lieu juste après, avant tout autre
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
| Groupe retiré dans Keycloak depuis l'émission du certificat | `28000` | `your access to this database was withdrawn` (indice : `pgate login`) |
| Base d'état injoignable depuis plus de `max_staleness_secs` | `57P03` | `pgate cannot check revocations right now, try again later` |
| Limite de sessions atteinte | `53300` | `pgate has reached its session limit, try again later` |
| Startup malformé | `08P01` | selon le défaut |
| Protocole autre que 3.x | `0A000` | `unsupported frontend protocol …` |

Un refus qui tient au certificat, à un verrou ou à la limite de sessions, et
chaque authentification réussie, produisent une ligne d'audit (cible de log
`pgate::audit`, événements `pg_auth_failed` avec `reason`, et
`pg_authenticated` avec `sub`, `username`, `serial`, `database`, `role`,
`peer`). Un startup malformé, un protocole non géré, une poignée de main TLS
ratée ou trop lente ne sont que des logs de débogage : il n'y a pas encore
d'identité à nommer. Le délai dépassé est compté
(`pgate_pg_connections_refused_total{reason="handshake_timeout"}`).

## Autorisation

Refus par défaut : une connexion passe si une règle de la politique nomme un
groupe de l'utilisateur, la base demandée et le rôle demandé. Sinon le client
reçoit `28000 … is not allowed to connect to database …`, la base cible n'est
pas contactée et l'audit reçoit `pg_access_denied`.

Une base peut demander en plus un niveau d'authentification ou un login
récent (`require_acr`, `max_auth_age_secs`) : la politique passée, un
certificat qui ne les a pas reçoit `28000 … asks for a stronger
authentication than yours` (ou `… a more recent authentication than yours`)
avec la commande à lancer, et l'audit
`pg_step_up_required` ([Authentification renforcée par base](../access/step-up.md)).

Il n'y a qu'un port, quel que soit le nombre de bases : c'est le paramètre
`database` du message de démarrage qui choisit la cible, parmi les clés de
`pgate.databases`.

Les règles, le rôle par défaut, le rechargement à chaud et les droits à
donner côté base cible sont dans [Politique d'accès](../access/policy.md).

## Connexion à la base cible

`pgated` ouvre **une connexion à la cible par session cliente** (pas de
pooling), sous le rôle PostgreSQL accordé :

- **TLS** (`tls: verify-full`, le défaut) : `SSLRequest`, puis vérification du
  certificat de la cible contre `tls_ca` et du nom d'hôte contre `host`.
  `tls_ca` est obligatoire dans ce mode : sans lui `pgated` refuse de démarrer.
  `tls: disable` n'a de sens que pour une base sur la même machine.
- **Authentification** (`auth: scram`, le défaut) : SCRAM-SHA-256 avec le mot
  de passe du rôle (`roles.<rôle>.password`, à fournir par variable
  d'environnement ou secret monté). Une cible qui demande le mot de passe en
  clair ou en MD5 est refusée : `pgated` ne l'envoie pas. Avec `auth: cert`,
  `pgated` présente à la place un certificat signé pour la session, sans mot
  de passe : voir [Authentification vers la base par certificat](../connections/upstream-cert-auth.md). Avec
  `auth: rds-iam`, il répond à la demande de mot de passe en clair d'une
  instance RDS par un jeton IAM signé pour la session, et seulement là :
  voir [Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md).
- **Startup** : `user` est le rôle accordé, `database` le `dbname` de la cible
  (par défaut le nom de l'entrée) ; les autres paramètres du client
  (`application_name`, `options`, `client_encoding`…) sont transmis tels
  quels, dans la version de protocole du client. Par le tunnel de la CLI,
  `application_name` commence par `pgate-cli/<commande>` ([Audit et observabilité](../observability/audit.md)).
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
verrouillée ou perd dans Keycloak le groupe qui lui ouvrait la base, quand un
administrateur la ferme, quand son certificat expire ou quand l'accès
temporaire qui l'a ouverte arrive à son terme : voir
[Révocation](../access/revocation.md) et [Accès temporaire sur demande](../access/access-requests.md).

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
`pg_session_start` (avec le rôle accordé, `group`, le groupe dont la règle
l'a ouvert, et `application_name`, ce que le client dit être, sans preuve) suivi de `pg_session_end` (`reason` : `closed`,
`connection_lost`, `shutdown`, `revoked`, `killed`, `membership_changed`,
`certificate_expired` ou `access_expired` ;
octets dans chaque sens ; durée).

## Configuration

Les clés de `pgate.listener` (adresse, certificat serveur, limites, arrêt) et
de `pgate.databases.<nom>` (hôte, TLS, authentification, rôles) sont dans
[Configuration de référence](../deploy/configuration.md#pgatelistener--port-postgresql).

En développement, `dev/gen-certs.sh` crée un certificat serveur auto-signé
(`dev/certs/pgated.{crt,key}`, SAN `localhost`, `127.0.0.1`, `::1`).

## Se connecter à la main

`pgate db connect`, `pgate db env` et `pgate db proxy` le font tout seuls (voir
[CLI `pgate`](../usage/cli.md#ouvrir-une-base)). Ce qu'ils font, avec les fichiers écrits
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

- Les mots de passe des rôles sont lus au démarrage : une rotation demande un
  redémarrage.
- Le PID que la cible met dans ses notifications (`NOTIFY`) et que renvoie
  `pg_backend_pid()` est le sien, pas celui annoncé au client.
- Pas de mise en commun des connexions : une session cliente, une connexion à
  la cible.
- Pas de révocation par numéro de série avant expiration : seul le verrou
  d'identité s'applique ([Révocation](../access/revocation.md)).
- La limite de connexions en handshake est globale, pas par adresse source.
- Les limites de la politique sont dans
  [Politique d'accès](../access/policy.md#limites-connues).
