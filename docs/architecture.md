# Architecture

Comment `pgated` est construit et ce qui se passe entre `pgate login` et la
première requête. Les raisons des choix sont dans
[l'ADR 0001](adr/0001-socle-r2e.md).

## Vue d'ensemble

```text
 poste de l'utilisateur                     serveur                         dépendances
┌──────────────────────┐          ┌───────────────────────────┐
│ navigateur ──────────┼── OIDC ──┼──────────────────────────►│ Keycloak
│   console web ───────┼─ HTTPS ─►│         pgated            │   ▲ JWKS, suivi des comptes
│ pgate (CLI) ─────────┼─ HTTPS ─►│ API de contrôle  :8080 ───┼───┘
│   ~/.pgate           │  jeton   │   certificats, admin,     │
│   clé + certificat   │          │   demandes, /console      ├──► base d'état (PostgreSQL)
│                      │          │   CA · politique ·        │    verrous, sessions, audit,
│ psql, DBeaver, ──────┼─ mTLS ──►│   verrous · sessions      │    demandes, limites de débit
│ application, agent   │ certif.  │                           │
│                      │          │ port PostgreSQL  :6432 ───┼──► bases cibles
│                      │          │                           │    TLS, rôle accordé
└──────────────────────┘          └────────────┬──────────────┘
                                               └──► bucket S3 (enregistrements, facultatif)
```

## Le dépôt

| Crate | Binaire | Rôle |
|---|---|---|
| `crates/pgate-common` | — | types partagés (identité, noms, erreurs, documents de l'API, lignes d'un enregistrement) |
| `crates/pgate-ca` | — | CA interne et format des certificats |
| `crates/pgate-proxy` | `pgated` | port PostgreSQL et API de contrôle |
| `crates/pgate-cli` | `pgate` | login, `db`, `run`, `mcp`, `request`, `admin` ([`cli.md`](cli.md)) |

Hors des crates : `console/`, la console web (SolidJS), construite avec Bun
et embarquée dans `pgated` à la compilation ([`console.md`](console.md)) ;
`integrations/claude-code/`, le plugin Claude Code
([`claude-code.md`](claude-code.md)).

## Un processus, deux ports

`pgated` est une seule application r2e qui écoute deux ports :

| Port | Protocole | Authentification | TLS terminé par |
|---|---|---|---|
| API de contrôle (`server.port`, 8080) | HTTP | jeton d'accès Keycloak (`Authorization: Bearer`) | le reverse proxy placé devant |
| Port PostgreSQL (`pgate.listener.listen`, 6432) | PostgreSQL | certificat client court | `pgated` lui-même |

Un seul processus, parce que les deux faces partagent le même état vivant.
Verrouiller une identité par l'API ferme ses sessions PostgreSQL dans le même
espace mémoire, sans bus entre deux services.

Il n'y a pas de mTLS côté API : c'est elle qui émet le certificat. Le port
PostgreSQL ne peut pas être déchiffré par un répartiteur : c'est `pgated` qui
vérifie le certificat du client ([`deployment.md`](deployment.md#répartiteur)).

## Les composants partagés

Ce sont les beans de l'application (`crates/pgate-proxy/src/app.rs`), créés au
démarrage dans l'ordre de leurs dépendances. Une erreur dans l'un d'eux arrête
le démarrage.

| Composant | Ce qu'il tient | Page |
|---|---|---|
| Validateur de jetons | le JWKS du realm, l'audience, le rôle d'administration | [`keycloak.md`](keycloak.md) |
| `Store` | la base d'état, ou la mémoire du processus sans elle | [`revocation.md`](revocation.md#fonctionnement) |
| `Locks` | une copie en mémoire des verrous et des groupes retirés | [`revocation.md`](revocation.md) |
| `Sessions` | le registre des sessions ouvertes sur cette instance | [`revocation.md`](revocation.md) |
| `UserCa` | la CA qui signe, et les CA acceptées en vérification | [`certificates.md`](certificates.md) |
| `PgTls` | le certificat serveur du port PostgreSQL | [`configuration.md`](configuration.md#pgatelistener--port-postgresql) |
| `Targets` | le catalogue des bases cibles et la façon de s'y authentifier | [`proxy.md`](proxy.md#connexion-à-la-base-cible) |
| `Policy` | les règles *groupe → (base, rôles)* et les rôles ouverts sur demande | [`policy.md`](policy.md) |
| `Grants`, `AccessRequests` | les accès temporaires en cours et les demandes | [`access-requests.md`](access-requests.md) |
| Limiteurs de débit | les budgets de l'API | [`rate-limits.md`](rate-limits.md) |
| `Audit` | l'émission des événements, vers les logs et la base d'état | [`audit.md`](audit.md) |
| `Recordings` | l'archive S3 des sessions enregistrées | [`session-recording.md`](session-recording.md) |
| `Console` | le client de la console web et ce que son jeton peut lire | [`console.md`](console.md) |
| `Readiness` | l'état de la base d'état et de Keycloak pour `/readyz` | [`audit.md`](audit.md#sondes) |

Autour d'eux, deux plugins : `PgListener`, qui sert le port PostgreSQL, et
`DirectorySyncPlugin`, qui interroge l'annuaire (Keycloak) à intervalle régulier
([`keycloak-sync.md`](keycloak-sync.md)). L'API est faite de contrôleurs :
certificats, bases, adresse du port, administration, console, enregistrements,
demandes d'accès, webhook de l'annuaire ([`sync-webhook.md`](sync-webhook.md)),
santé, information ([`api.md`](api.md)). La console elle-même est servie sous
`/console`, hors de `/api/`.

Les sessions PostgreSQL tournent sur leur propre pool, de taille
`pgate.listener.max_sessions` et sans file d'attente : une session vit des
heures et ne doit pas affamer les tâches de fond ; une connexion qui ne peut
pas démarrer est refusée tout de suite.

## La base d'état

Une base PostgreSQL commune à toutes les instances. `pgated` y crée ses
tables au démarrage. Elle porte :

| Donnée | Sert à |
|---|---|
| Verrous d'identité, groupes retirés | couper un accès partout ([`revocation.md`](revocation.md)) |
| Identités connues et certificats en cours | verrouiller par nom, savoir qui suivre dans Keycloak |
| Sessions ouvertes, avec l'`application_name` déclaré | `pgate admin sessions`, `sessions kill` depuis n'importe quelle instance |
| Demandes d'accès et accès temporaires | ouvrir un rôle pour un temps ([`access-requests.md`](access-requests.md)) |
| Bail du suivi de Keycloak | une seule instance interroge Keycloak à la fois |
| Piste d'audit | `pgate admin audit` ([`audit.md`](audit.md)) |
| Fenêtres des limites de débit | une limite commune aux instances ([`rate-limits.md`](rate-limits.md)) |

Les instances se préviennent par `LISTEN`/`NOTIFY` sur cette base : verrou
posé, session à fermer, annulation de requête arrivée sur une autre instance.
Chaque instance relit aussi les verrous toutes les `resync_secs` : une
notification perdue retarde une révocation, elle ne la perd pas.

Sans base d'état, tout reste en mémoire : une seule instance, pour le
développement. Quand elle tombe, `pgated` échoue fermé
([`revocation.md`](revocation.md#si-la-base-détat-tombe)).

## Le chemin d'une session

### 1. `pgate login`

1. La CLI demande à `pgated` où se connecter (`GET /api/v1/auth`).
2. Elle ouvre le navigateur sur Keycloak (Authorization Code + PKCE).
3. Elle génère une paire de clés et envoie un CSR à `POST /api/v1/certs` avec
   le jeton d'accès.
4. `pgated` valide le jeton, vérifie que l'identité n'est pas verrouillée,
   et signe un certificat qui porte `sub`, nom, groupes et rôle
   d'administration ([`certificates.md`](certificates.md#format-dun-certificat-utilisateur)).
5. La CLI vérifie le certificat et l'enregistre dans `~/.pgate`
   ([`cli.md`](cli.md#ce-qui-est-stocké)).

### 2. Connexion à une base

```text
client ── TLS + certificat ──► pgated
                                 1. vérifie le certificat contre les CA utilisateurs
                                 2. refuse une identité verrouillée
                                 3. politique : groupes → (base, rôle),
                                    ou un accès temporaire approuvé
                                 4. niveau et âge du login, si la base en demande
                                 5. ouvre une connexion à la cible sous le rôle accordé
                                 6. relaie les octets dans les deux sens,
                                    et les enregistre si la base le demande
client ◄────────────────────── pgated ◄──── TLS ; SCRAM, certificat ou jeton IAM ──── base cible
```

Le client est `psql` lancé par `pgate db connect`, le tunnel de
`pgate db proxy`, de `pgate run`, de `pgate db query` ou de `pgate mcp`, ou
tout client qui présente lui-même le certificat. Chaque
étape est détaillée dans [`proxy.md`](proxy.md). Une session cliente fait une
connexion à la cible : il n'y a pas de mise en commun.

### 3. Fin

Une session se termine quand un côté ferme, quand l'identité est verrouillée
ou perd le groupe qui lui ouvrait la base, quand un administrateur la ferme,
quand son certificat ou son accès temporaire expire, ou à l'arrêt de l'instance
([`proxy.md`](proxy.md#fin-de-session)). Chaque étape laisse un événement
dans la piste d'audit.

## Ce qui est lu quand

| Donnée | Lue |
|---|---|
| Configuration, catalogue des bases, CA, certificat serveur, mots de passe des rôles | au démarrage |
| Fichier de politique (`pgate.policy.file`) | au démarrage, puis sur `SIGHUP` |
| Verrous, groupes retirés | en continu, depuis la base d'état |
| Groupes d'un utilisateur | dans son certificat, corrigés par le suivi de Keycloak |
