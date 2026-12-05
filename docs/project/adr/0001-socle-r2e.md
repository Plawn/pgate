# ADR 0001 — Socle : r2e, un processus, deux listeners

- Statut : accepté
- Date : 2026-12-02

## Contexte

pgate donne accès à des bases PostgreSQL derrière un SSO Keycloak, à la manière
de Teleport : l'utilisateur s'authentifie par OIDC, reçoit un certificat client
court (~8 h), et se connecte à un proxy qui termine le mTLS, applique une
politique groupes → (base, rôle PG) et relaie vers la base cible.

## Décisions

### 1. Nom : `pgate`

Crates `pgate-common`, `pgate-ca`, `pgate-proxy`, `pgate-cli` ; binaires
`pgated` (démon) et `pgate` (CLI). Le dossier du dépôt reste `pggate`.

### 2. `pgated` est une seule application r2e avec deux listeners

- le **port PostgreSQL** (`pgate.listener.listen`, 6432 par défaut), servi par
  le plugin `PgListener` depuis un hook `on_serve` ;
- l'**API de contrôle HTTP** (`server.port`, 8080), en contrôleurs r2e.

Un seul processus parce que les deux faces partagent le même état vivant : la
CA, la politique, le cache de verrous, le registre des sessions. Révoquer un
utilisateur par l'API doit couper ses sessions PG dans le même espace mémoire,
sans bus entre deux services.

Le socket PG est obtenu par `ServeContext::bind_tcp` et la boucle d'accept est
une tâche suivie (`track_named`) : elle participe à l'arrêt gracieux de r2e au
même titre que le serveur HTTP. Si le port PG ne peut pas être lié, le
processus s'arrête (`StopHandle`) : un proxy sans port PostgreSQL n'est pas
dégradé, il est cassé.

### 3. Pool de sessions dédié

Les sessions PG tournent sur leur **propre** `PoolExecutor`
(`max_concurrent = pgate.listener.max_sessions`, file d'attente nulle), pas sur
le pool partagé du plugin `Executor`. Une session vit des heures ; sur le pool
partagé, `max_sessions` sessions affameraient le scheduler et les tâches de
fond. Sans file d'attente, une connexion qui ne peut pas démarrer est refusée
tout de suite au lieu de garder un socket ouvert. Point validé : `PoolExecutor::new`
avec son propre `ExecutorConfig` cohabite avec le plugin `Executor`.

### 4. Ordre d'arrêt

Sur SIGTERM (ou `StopHandle::stop()`) :

1. le token d'arrêt se déclenche : la boucle d'accept se termine, plus aucune
   connexion PG n'est acceptée ; le serveur HTTP draine (`server.drain-timeout`) ;
2. les sessions en cours ont `pgate.listener.drain_timeout_secs` pour finir
   d'elles-mêmes, puis reçoivent `57P01` et ont
   `pgate.listener.shutdown_timeout_secs` pour se fermer proprement ;
3. passé ce délai, elles sont abandonnées et le processus sort.

La tâche du listener ne se termine qu'une fois le pool vidé (ou le délai
écoulé) : le processus ne sort jamais sous une session vivante sans l'avoir
décidé. Vérifié par `tests/smoke.rs` (binaire réel, SIGTERM, code de sortie 0).

### 5. Authentification de l'API de contrôle : jeton Keycloak

L'API est appelée par la CLI avec le jeton d'accès Keycloak de l'utilisateur
(`Authorization: Bearer`), validé par `r2e-security` (JWKS du realm) ;
les routes d'administration exigent le rôle client `pgate-admin` (vérifié
dans le contrôleur, sur l'identité tirée du jeton). Pas de mTLS
côté API : c'est précisément l'endpoint qui émet le certificat. Le TLS de l'API
est terminé par Traefik ; le port PG, lui, termine son TLS dans `pgated`
(Traefik ne voit qu'un flux TCP opaque — PostgreSQL négocie TLS après un
préambule en clair, `SSLRequest`).

### 6. Configuration

`application.yaml` typé (`RootConfig` → `PgateSettings`, `deny_unknown_fields`).
Les secrets passent par des placeholders `${VAR:défaut}` et sont masqués dans
les sorties `Debug`. Le fichier est lu depuis le répertoire courant : `pgated`
se lance depuis `crates/pgate-proxy/` en développement.

## Points ouverts

- **Modèle d'identité côté base** : par défaut, *rôle partagé par groupe*
  (`demo_ro`, `demo_rw`). Tranché depuis : le rôle reste partagé, et le
  proxy peut s'authentifier sans mot de passe, par certificat
  ([Authentification vers la base par certificat](../../connections/upstream-cert-auth.md)) ou jeton IAM RDS
  ([Jeton IAM vers Amazon RDS et Aurora](../../connections/upstream-rds-iam.md)). Un rôle PG par
  utilisateur a été évalué et écarté
  ([pourquoi](../../connections/upstream-cert-auth.md#option-évaluée--un-rôle-postgresql-par-utilisateur)) ; l'identité Keycloak est dans la
  piste d'audit, pas dans la base.
- **`server.workers: per-core`** : le mode shardé de r2e (SO_REUSEPORT) ne
  concerne que le serveur HTTP. Le port PG a un seul accepteur ; à ne pas
  activer sans avoir vérifié que les hooks `on_serve` ne s'exécutent qu'une
  fois.
- **Dev-reload** : le hook est enregistré « à chaque cycle » pour reprendre le
  socket, mais le pool de sessions est fermé en fin de cycle. À revoir si
  `r2e dev` devient le mode de travail courant.
- **Dépôt distant et CI** : le dépôt est sur GitHub ; le workflow
  `.github/workflows/ci.yml` vérifie sous Linux et macOS, joue la suite de
  bout en bout, construit la CLI sous Windows et l'image.
