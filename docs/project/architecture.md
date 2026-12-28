# Architecture

Comment `pyled` est construit et ce qui se passe entre `pyle login` et la
première requête. Les raisons des choix sont dans
[l'ADR 0001](adr/0001-socle-r2e.md).

## Vue d'ensemble du parcours PostgreSQL

```text
 poste de l'utilisateur                     serveur                         dépendances
┌──────────────────────┐          ┌───────────────────────────┐
│ navigateur ──────────┼── OIDC ──┼──────────────────────────►│ Keycloak
│   console web ───────┼─ HTTPS ─►│         pyled            │   ▲ JWKS, suivi des comptes
│ pyle (CLI) ─────────┼─ HTTPS ─►│ API de contrôle  :8080 ───┼───┘
│   ~/.pyle            │  jeton   │   certificats, admin,     │
│   profil, certificat │          │   demandes, /console      ├──► base d'état (PostgreSQL)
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
| `crates/pyle-common` | — | types partagés (identité, noms, erreurs, documents de l'API, lignes d'un enregistrement) |
| `crates/pyle-client` | — | SDK et trousseaux natifs |
| `crates/pyle-policy` | — | Décisions et listes de droits SQL et SSH, sans accès réseau |
| `crates/pyle-audit` | — | Signature et vérification de reçus PostgreSQL |
| `crates/pyle-testkit` | — | Coupures TCP déterministes dans les tests |
| `crates/pyle-ca` | — | CA interne et format des certificats |
| `crates/pyle-proxy` | `pyled` | ports SQL, bastion SSH et API de contrôle |
| `crates/pyle-cli` | `pyle`, `pyle-agent` | [CLI](../usage/cli.md) et [démon local](../usage/agent.md) |

Hors des crates : `console/`, la console web (SolidJS), construite avec Bun
et embarquée dans `pyled` à la compilation ([Console web](../observability/console.md)) ;
`integrations/claude-code/`, le plugin Claude Code
([Claude Code avec pyle](../usage/claude-code.md)).

## Un processus et plusieurs ports

`pyled` sert l'API et les protocoles configurés dans une application r2e.

| Port | Protocole | Authentification | Terminaison du chiffrement |
|---|---|---|---|
| API de contrôle (`server.port`, 8080) | HTTP | jeton d'accès OIDC (`Authorization: Bearer`) | le reverse proxy placé devant |
| Port PostgreSQL (`pyle.listener.listen`, 6432) | PostgreSQL | certificat client court | `pyled` lui-même |
| `pyle.listeners.mysql` (6306) | MySQL et Doris | certificat client court | `pyled` |
| `pyle.listeners.clickhouse_http` (8443) | ClickHouse HTTPS | certificat client court | `pyled` |
| `pyle.listeners.clickhouse_native` (9440) | ClickHouse Native | certificat client court | `pyled` |
| `pyle.ssh.listener.listen` (2222) | SSH | certificat OpenSSH | `pyled` |

Les [ports SQL](../connections/multi-engines.md) et le [bastion SSH](../usage/ssh.md)
partagent l'état du processus avec l'API. Une révocation peut ainsi fermer
les sessions locales sans passer par un autre service.

Il n'y a pas de mTLS côté API : c'est elle qui émet le certificat. Le port
PostgreSQL ne peut pas être déchiffré par un répartiteur : c'est `pyled` qui
vérifie le certificat du client ([Déploiement](../deploy/deployment.md#répartiteur)).

## Les composants partagés

Ce sont les beans de l'application (`crates/pyle-proxy/src/app.rs`), créés au
démarrage dans l'ordre de leurs dépendances. Une erreur dans l'un d'eux arrête
le démarrage.

| Composant | Ce qu'il tient | Page |
|---|---|---|
| Validateur de jetons | le JWKS du realm, l'audience, le rôle d'administration | [Keycloak](../identity/keycloak.md) |
| `Store` | la base d'état, ou la mémoire du processus sans elle | [Révocation](../access/revocation.md#fonctionnement) |
| `Locks` | une copie en mémoire des verrous et des groupes retirés | [Révocation](../access/revocation.md) |
| `Sessions` | le registre des sessions ouvertes sur cette instance | [Révocation](../access/revocation.md) |
| `UserCa` | la CA qui signe, et les CA acceptées en vérification | [Certificats et CA](../reference/certificates.md) |
| `PgTls` | le certificat serveur du port PostgreSQL | [Configuration de référence](../deploy/configuration.md#pylelistener--port-postgresql) |
| `Targets` | le catalogue commun à `pyle.databases` et `pyle.instances`, avec les identifiants des rôles | [Bases et instances](../deploy/databases.md) |
| `Policy` | les règles *groupe → (base, rôles)* et les rôles ouverts sur demande | [Politique d'accès](../access/policy.md) |
| `Grants`, `AccessRequests` | les accès temporaires en cours et les demandes | [Accès temporaire sur demande](../access/access-requests.md) |
| Limiteurs de débit | les budgets de l'API | [Limites de débit](../access/rate-limits.md) |
| `Audit` | les événements vers les logs, la base d'état et les [collecteurs SIEM](../observability/siem.md) | [Audit et observabilité](../observability/audit.md) |
| `Recordings` | l'archive S3 des sessions enregistrées | [Enregistrement des sessions](../observability/session-recording.md) |
| `Console` | le client de la console web et ce que son jeton peut lire | [Console web](../observability/console.md) |
| `Readiness` | l'état de la base d'état et de Keycloak pour `/readyz` | [Audit et observabilité](../observability/audit.md#sondes) |

`PgListener` sert les protocoles SQL et `SshListener` le bastion.
`DirectorySyncPlugin` assure le [suivi de Keycloak](../identity/keycloak-sync.md)
et `MdmSyncPlugin` vérifie la [conformité des postes](../usage/macos-mdm.md).
Les contrôleurs exposent l'[API de contrôle](../reference/api.md), y compris
les routes de provisionnement [SCIM](../identity/oidc-scim.md).
La console est servie sous `/console`.

Chaque port SQL possède son propre pool sans file d'attente.
`max_sessions` limite les sessions authentifiées. Des places supplémentaires
sont réservées aux connexions en cours d'authentification.

## La base d'état

Une base PostgreSQL commune à toutes les instances. `pyled` y crée ses
tables au démarrage. Elle porte :

| Donnée | Sert à |
|---|---|
| Verrous d'identité, groupes retirés | couper un accès partout ([Révocation](../access/revocation.md)) |
| Identités connues et certificats en cours | verrouiller par nom, savoir qui suivre dans Keycloak |
| Sessions ouvertes, avec l'`application_name` déclaré | `pyle admin sessions`, `sessions kill` depuis n'importe quelle instance |
| Demandes d'accès et accès temporaires | ouvrir un rôle pour un temps ([Accès temporaire sur demande](../access/access-requests.md)) |
| Bail du suivi de Keycloak | une seule instance interroge Keycloak à la fois |
| Piste d'audit | `pyle admin audit` ([Audit et observabilité](../observability/audit.md)) |
| Fenêtres des limites de débit | une limite commune aux instances ([Limites de débit](../access/rate-limits.md)) |

Les instances se préviennent par `LISTEN`/`NOTIFY` sur cette base : verrou
posé, session à fermer, annulation de requête arrivée sur une autre instance.
Chaque instance relit aussi les verrous toutes les `resync_secs` : une
notification perdue retarde une révocation, elle ne la perd pas.

Sans base d'état, tout reste en mémoire : une seule instance, pour le
développement. Quand elle tombe, `pyled` échoue fermé
([Révocation](../access/revocation.md#si-la-base-détat-tombe)).

## Le chemin d'une session PostgreSQL

### 1. `pyle login`

1. La CLI demande à `pyled` où se connecter (`GET /api/v1/auth`).
2. Elle ouvre le navigateur sur le fournisseur OIDC (Authorization Code + PKCE).
3. Elle génère une paire de clés et envoie un CSR à `POST /api/v1/certs` avec
   le jeton d'accès.
4. `pyled` valide le jeton, vérifie que l'identité n'est pas verrouillée,
   et signe un certificat qui porte `sub`, nom, groupes et rôle
   d'administration ([Certificats et CA](../reference/certificates.md#format-dun-certificat-utilisateur)).
5. La CLI vérifie le certificat et l'enregistre dans `~/.pyle`
   ([CLI `pyle`](../usage/cli.md#ce-qui-est-stocké)).

### 2. Connexion à une base

```text
client ── TLS + certificat ──► pyled
                                 1. vérifie le certificat contre les CA utilisateurs
                                 2. refuse une identité verrouillée
                                 3. politique : groupes → (base, rôle),
                                    ou un accès temporaire approuvé
                                 4. niveau et âge du login, exigences sur le poste
                                 5. ouvre une connexion à la cible sous le rôle accordé
                                 6. relaie les échanges et, si configuré, enregistre
                                    les requêtes et leur issue
client ◄────────────────────── pyled ◄──── TLS ; SCRAM, certificat ou jeton IAM ──── base cible
```

Par défaut, `pyle db connect` lance `psql` derrière un tunnel local
authentifié. Le tunnel présente le certificat à `pyled`. Avec un
[profil fichier](../usage/cli.md#ce-qui-est-stocké), un pilote compatible
peut aussi présenter lui-même le certificat. Chaque
étape est détaillée dans [Port PostgreSQL](../reference/proxy.md). Une session cliente fait une
connexion à la cible : il n'y a pas de mise en commun.

### 3. Fin

Une session se termine quand un côté ferme, quand l'identité est verrouillée
ou perd le groupe qui lui ouvrait la base, quand un administrateur la ferme,
quand son certificat ou son accès temporaire expire, ou à l'arrêt de l'instance
([Port PostgreSQL](../reference/proxy.md#fin-de-session)). Chaque étape laisse un événement
dans la piste d'audit.

## Ce qui est lu quand

| Donnée | Lue |
|---|---|
| Configuration, catalogue des bases, CA, certificat serveur | au démarrage |
| Mots de passe des rôles | au démarrage, avec [rotation à chaud](../deploy/secrets.md) possible pour Infisical et HTTP/JSON |
| Fichier de politique (`pyle.policy.file`) | au démarrage, puis sur `SIGHUP` |
| Verrous, groupes retirés | en continu, depuis la base d'état |
| Groupes d'un utilisateur | dans son certificat, corrigés par le suivi de Keycloak |
