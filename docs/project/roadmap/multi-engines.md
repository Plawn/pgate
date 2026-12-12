# Feuille de route — Support Apache Doris et ClickHouse

Ce document rassemble l'étude et le plan d'exécution pour étendre `pgate` au-delà
de PostgreSQL, en ajoutant le support d'**Apache Doris** et de **ClickHouse**.
Ce document conserve le plan de conception initial. Le [guide de configuration](../../connections/multi-engines.md)
décrit les fonctions livrées et leurs limites. La phase 4a est disponible en option.
La phase 4b (inspection SQL du flux Native) reste ouverte.

## Ce qui est déjà prêt vs ce qui est couplé à PostgreSQL

Le plan de contrôle de `pgate` est déjà presque entièrement indépendant du moteur
de base de données :

- **Identité et certificats** : OIDC/Keycloak, `pgate-ca` (certificats clients
  courts mTLS avec extension `Identity`), rotation de CA.
- **Autorisation et gouvernance** : politique *groupes → (base, rôle)*, demandes
  d'accès temporaires (`access-requests`), authentification renforcée
  (`step-up`), limites de débit.
- **Cycle de vie et observabilité** : verrous (`Locks`), suivi des groupes
  (`Memberships`, `DirectorySync`), registre distribué (`Sessions`, `Store`,
  `revocation`), piste d'`Audit`, archivage S3 des enregistrements (`Recordings`),
  commandes `pgate login / status / logout / request / admin`.

Le couplage PostgreSQL est concentré dans quatre zones :

| Zone | Fichiers actuels |
|---|---|
| Protocole filaire et session | `crates/pgate-proxy/src/pg/` (`listener.rs`, `session/`, `upstream/`, `query_log.rs`, `exchange.rs`, `cancel.rs`) |
| Enregistreur | `crates/pgate-proxy/src/recording/recorder.rs` (couplé à `pg::exchange::Exchange`) |
| Configuration et contrats API | `crates/pgate-proxy/src/config/{databases,listener,upstream_auth}.rs`, `crates/pgate-common/src/{api,recording}.rs` |
| Clients CLI et console | `crates/pgate-cli/src/{db,tunnel,query,run,mcp}/`, `console/` |

## Décisions structurantes

### 1. Protocoles ciblés

- **Apache Doris → protocole filaire MySQL (port FE `9030`)**. Il couvre
  `mysql`, JDBC/ODBC, DBeaver/DataGrip, les outils BI (Superset, Metabase,
  Tableau) et ouvre presque gratuitement la porte à **MySQL, MariaDB, StarRocks
  et TiDB**. L'API HTTP FE (`8030`, dont Stream Load avec redirection `307` vers
  les nœuds BE) et Arrow Flight SQL sont explicitement hors périmètre initial.
- **ClickHouse → HTTP(S) (`8123`/`8443`) en priorité, Native TCP (`9000`/`9440`)
  ensuite**. HTTP(S) couvre la majorité des clients et BI, simplifie le streaming,
  l'audit et `pgate mcp`. Native TCP répond au besoin de `clickhouse-client` et
  des pilotes natifs (`clickhouse-go`, `clickhouse-rs`). Les ports de
  compatibilité MySQL (`9004`) et PostgreSQL (`9005`) de ClickHouse restent trop
  limités (types, formats, auth) pour servir de socle produit.

### 2. Un listener par protocole

`pgated` ouvrira **un port dédié par protocole activé** (par exemple `:6432`
PostgreSQL, `:6306` MySQL/Doris, `:8443` ClickHouse HTTPS, `:9440` ClickHouse
Native), uniquement si au moins une cible de ce moteur est configurée.

Un seul port multiplexé TLS (ALPN/SNI) ne fonctionne pas avec les clients
MySQL/Doris natifs : le protocole MySQL est *server-first* (le client attend le
paquet d'accueil du serveur avant de négocier TLS). Le multiplexage ALPN pourra
être envisagé plus tard uniquement pour le trafic issu de `pgate db proxy` dans
les déploiements où un seul port TCP peut être exposé.

### 3. Frontière d'isolation multi-bases (`USE db`, cross-db)

Sur PostgreSQL, une connexion est attachée à une seule base dès le
`StartupMessage`. Sur **Apache Doris** (`USE autre_db`, `SWITCH catalog`,
requêtes `autre_db.table`) et **ClickHouse** (`SELECT ... FROM autre_db.table`),
une même session peut atteindre plusieurs bases.

Dans `pgate`, une entrée de `pgate.databases` pour Doris ou ClickHouse représente
donc un **endpoint cible + base par défaut**, et l'isolation effective entre
bases/catalogues doit être portée par les **privilèges RBAC du rôle accordé côté
Doris ou ClickHouse**.

### 4. Compatibilité ascendante

- Toute base sans champ `engine` dans `application.yaml` reste `postgres`.
- `pgate.listener` reste accepté comme alias du listener PostgreSQL.
- Les nouveaux champs de `pgate-common` (`engine`, endpoints supplémentaires de
  `GET /api/v1/proxy`) ont des valeurs par défaut serde pour ne pas casser une
  CLI ou des enregistrements S3 existants.

## Plan d'exécution en 4 phases

Chaque phase est livrable et testable indépendamment :

| Phase | Contenu | Critère de fin | Détail |
|---|---|---|---|
| **1. Socle multi-moteur** | `Engine`, découplage `proxy/` vs `engines/postgres/`, trait `ProtocolExchange`, config & API multi-endpoints, CLI/console prêts | Zéro régression sur toute la suite PG (unitaire + E2E) ; aucune référence PG en dur dans le socle partagé | [Phase 1 — Socle](multi-engines-socle.md) |
| **2. ClickHouse HTTP(S)** | Reverse proxy HTTPS mTLS en streaming, auth `password` et `cert` (`SSL_CERT`), `log_queries`, `record_sessions`, `log_comment`, `db proxy` HTTP local, `db query`/`schema`/`mcp` | Requêtes streaming validées sur `clickhouse-server`, révocation en vol, `pgate mcp` en `readonly=1` | [Phases 2 & 4 — ClickHouse](multi-engines-clickhouse.md) |
| **3. Apache Doris (MySQL)** | Listener MySQL mTLS (*server-first*), `mysql_native_password`, relais binaire, `QueryTap`/`Exchange` MySQL, `db connect` (`mysql`), `db proxy`, `db query`/`schema` | Connexion `mysql` et DBeaver via `db proxy`, `log_queries` sans fuite de paramètres liés, tests sur Doris FE | [Phase 3 — Apache Doris](multi-engines-doris.md) |
| **4. ClickHouse Native TCP** | Listener `:9440`, handshake `ClientHello`/`ServerHello` + relais binaire, puis parseur versionné pour `log_queries` et `record_sessions` | `clickhouse-client --secure` et `db proxy` opérationnels, tests sur `clickhouse-server` | [Phases 2 & 4 — ClickHouse](multi-engines-clickhouse.md#phase-4--clickhouse-native-tcp-9000--9440) |

## Matrice cible des fonctionnalités

| Fonctionnalité | PostgreSQL | ClickHouse HTTP(S) | Apache Doris (MySQL) | ClickHouse Native |
|---|---|---|---|---|
| Auth upstream mot de passe | SCRAM-SHA-256 | `X-ClickHouse-Key` | `mysql_native_password` | Mot de passe `ClientHello` |
| Auth upstream sans mot de passe | `cert`, `rds-iam` | `cert` (`SSL_CERT`), `jwt` (futur) | `cert` (si mTLS FE) | `cert` (`SSL_CERT`) |
| `log_queries` | Oui | Oui (tronqué avant données `FORMAT`) | Oui (`COM_QUERY` / `PREPARE`) | Phase 4b (versionné) |
| `record_sessions` (S3) | Oui | Oui (via `X-ClickHouse-Summary`) | Oui (machine à états MySQL) | Phase 4b (versionné) |
| Révocation / `sessions kill` | Fermeture TCP + `57P01` | Refus par requête + coupure en vol + `KILL QUERY` | Fermeture TCP + `ERR_Packet` | Fermeture TCP |
| `pgate db connect` | `psql` | Via `db proxy` (ou `curl`) | `mysql` | `clickhouse-client` |
| `pgate db proxy` | Tunnel PG | Tunnel HTTP local | Tunnel MySQL local | Tunnel TCP Native |
| `pgate db query` / `schema` / `mcp` | `tokio-postgres` (`READ ONLY`) | HTTP `JSONCompact` + `readonly=1` | Client MySQL (rôle RO obligatoire pour MCP) | Couvert par HTTP |

## Risques et hors périmètre

- **Doris Stream Load (`:8030`)** : la redirection `307` de FE vers les nœuds BE
  impose soit de réécrire les URLs vers un proxy de BE, soit de proxifier chaque
  BE. À traiter dans une étude dédiée si l'ingestion HTTP via `pgate` est demandée.
- **Annulation MySQL (`KILL QUERY <id>`)** : le `connection_id` annoncé dans le
  handshake synthétique de `pgated` ne correspond pas à celui attribué ensuite
  par Doris FE.
- **Mode lecture seule `pgate mcp` sur Doris** : Doris n'offre pas la garantie
  transactionnelle `BEGIN READ ONLY` de PostgreSQL ; la sécurité MCP devra
  reposer sur un rôle Doris lecture seule, documenté et vérifié.
- **Nommage des événements d'audit et tableaux Grafana** : les événements
  actuels sont préfixés `pg_` (`pg_session_start`, `pg_query`, `pg_session_end`).
  Avant la phase 2, trancher entre conserver ces noms avec un champ `engine` dans
  `detail` ou introduire des noms génériques (`db_session_start`…) avec alias de
  transition dans `deploy/grafana/pgate.json`.
