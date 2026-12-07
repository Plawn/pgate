# Phase 1 — Socle multi-moteur

Objectif : préparer le workspace à accueillir plusieurs moteurs sans modifier le
comportement existant sur PostgreSQL. À l'issue de cette phase, tous les tests
unitaires, d'intégration et E2E existants doivent passer à l'identique.

## 1. Types partagés (`crates/pgate-common`)

- Ajouter `Engine` dans `crates/pgate-common` :

  ```rust
  #[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
  #[serde(rename_all = "kebab-case")]
  pub enum Engine {
      #[default]
      Postgres,
      Doris,
      Clickhouse,
  }
  ```

- Compléter les contrats de `crates/pgate-common/src/api.rs` avec rétrocompatibilité
  (`#[serde(default)]`) :
  - `DatabaseAccess` : ajouter `engine: Engine` et, si pertinent pour ClickHouse,
    les protocoles disponibles (`protocols: Vec<Protocol>`).
  - `SessionInfo` : ajouter `engine: Engine`.
  - `ProxyResponse` : conserver `host`, `port`, `ca` (PostgreSQL) et ajouter une
    table optionnelle `endpoints: BTreeMap<Protocol, EndpointInfo>` (avec
    `Protocol = Postgres | Mysql | ClickhouseHttp | ClickhouseNative`) pour que
    la CLI découvre automatiquement les ports actifs.
- Compléter `crates/pgate-common/src/recording.rs` :
  - `RecordingStart` : ajouter `#[serde(default)] pub engine: Engine`.
  - Vérifier que `StatementKind` et `StatementOutcome` couvrent MySQL et
    ClickHouse sans ajout inutile (`Query`, `Parse`, `Execute` ; `Error { code,
    message }` couvre SQLSTATE, codes numériques MySQL et codes d'exception
    ClickHouse).

## 2. Configuration (`crates/pgate-proxy/src/config/`)

### `DatabaseSettings` (`config/databases.rs`)

- Ajouter `#[serde(default)] pub engine: Engine`.
- Calculer le port par défaut selon le moteur quand `port` est omis (`5432`
  PostgreSQL, `9030` Doris, `8443` ClickHouse HTTP, `9440` ClickHouse Native).
- Pour ClickHouse, prévoir la coexistence éventuelle de deux ports upstream sur
  une même cible (ex. `port` pour HTTP(S) et `native_port: Option<u16>` pour le
  port natif, ou un bloc `protocols`), afin d'éviter de dupliquer les règles de
  politique entre HTTP et Native pour une même base.

### `UpstreamAuthMethod` (`config/upstream_auth.rs`)

- Conserver la validation stricte au démarrage (`Target::with_issuers`), en
  refusant toute combinaison `(engine, auth)` impossible :

  | Moteur | Méthodes `auth` autorisées |
  |---|---|
  | `postgres` | `scram` (défaut), `cert`, `rds-iam` |
  | `doris` | `password` (défaut, `mysql_native_password`), `cert` |
  | `clickhouse` | `password` (défaut), `cert` (`SSL_CERT`), `jwt` (ultérieur) |

- Conserver `scram` comme défaut pour `postgres` et résoudre le défaut par moteur
  lors de la construction du catalogue (pas d'état ambigu en aval).

### Listeners (`config/listener.rs`)

- Introduire une structure `ListenersSettings` :
  - `postgres: Option<ListenerSettings>` (alimenté par l'ancien `pgate.listener`
    s'il est présent, pour ne casser aucun `application.yaml` existant).
  - `mysql: Option<ListenerSettings>` (Doris / MySQL, port par défaut `6306`).
  - `clickhouse_http: Option<ListenerSettings>` (port par défaut `8443`).
  - `clickhouse_native: Option<ListenerSettings>` (port par défaut `9440`).
- Validation au démarrage :
  - Refuser une base configurée pour un moteur dont le listener n'est pas
    configuré (ex. cible `doris` sans listener `mysql`).
  - Refuser deux listeners liés sur la même adresse `host:port`.
  - Partager la configuration TLS serveur par défaut (`tls_cert`, `tls_key`,
    `tls_ca`, `tls_key_exchange`) si un listener secondaire ne la surcharge pas.

## 3. Refactoring dans `crates/pgate-proxy`

### Découpage des modules

Remplacer le bloc monolithique `src/pg/` par une séparation nette entre le socle
de proxy et chaque protocole :

```text
crates/pgate-proxy/src/
  proxy/
    mod.rs
    context.rs        # SessionContext commun (UserCa, Locks, Policy, Sessions, Recordings, SessionCounter)
    authorize.rs      # vérif cert, locks, memberships, policy.decide, step-up, ouverture Sessions::open
    relay.rs          # pompe TCP bidirectionnelle + Traffic (ex pg/session/relay.rs)
    tls.rs            # acceptor serveur + kx post-quantique (ex pg/tls.rs + pg/kx.rs)
    proxy_protocol.rs # PROXY protocol v1/v2 (ex pg/proxy_protocol.rs)
    targets.rs        # catalogue Targets indexé par DatabaseName, typé par moteur
    listener.rs       # orchestration générique de la boucle accept + PoolExecutor + drain gracieux
  engines/
    mod.rs
    postgres/         # code PG actuel (protocol, handshake, upstream, cancel, query_log, exchange)
    mysql/            # Phase 3 (Apache Doris)
    clickhouse/       # Phases 2 (http) et 4 (native)
```

### Découplage du `Recorder` (`src/recording/`)

Aujourd'hui `crates/pgate-proxy/src/recording/recorder.rs` instancie directement
`crate::pg::exchange::Exchange`. Deux usages doivent coexister :

1. **Protocoles flux TCP** (PostgreSQL, Doris/MySQL, ClickHouse Native) :
   extraire un trait `ProtocolExchange: Send` :

   ```rust
   pub trait ProtocolExchange: Send {
       fn client(&mut self, bytes: &[u8], now_ms: u64);
       fn server(&mut self, bytes: &[u8], now_ms: u64, emit: &mut dyn FnMut(RecordedStatement));
       fn finish(&mut self, now_ms: u64, emit: &mut dyn FnMut(RecordedStatement));
       fn lost(&self) -> bool;
       fn statements(&self) -> u64;
   }
   ```

   `Recordings::start(start, Box<dyn ProtocolExchange>)` devient indépendant du
   protocole.
2. **Protocoles requête/réponse** (ClickHouse HTTP) : exposer un `StatementRecorder`
   (ou méthode `Recorder::record_statement(RecordedStatement)`) qui envoie
   directement chaque requête terminée dans le canal `mpsc::Sender<RecordingLine>`
   du `writer` S3, sans passer par une machine à états d'octets.

### Base d'état (`store/` et migrations)

- Ajouter une colonne `engine TEXT NOT NULL DEFAULT 'postgres'` sur la table des
  sessions ouvertes (nouvelle migration SQL) pour que `pgate admin sessions` et
  la console web affichent le moteur à travers toute la flotte.
- Vérifier les métriques Prometheus (`src/metrics.rs`) : ajouter le label
  `engine` là où c'est utile sans casser les séries existantes (ou sur de
  nouvelles métriques si nécessaire).

### Audit : trancher le nommage des événements

Deux options à décider avant la phase 2 :

- **Option 1 (compatibilité maximale)** : garder les événements d'audit actuels
  pour PostgreSQL et ajouter `engine` dans `detail`, ou utiliser des noms par
  moteur (`ch_query`, `mysql_query`).
- **Option 2 (unification propre)** : introduire `db_session_start`,
  `db_session_end`, `db_query` avec `engine` en attribut, en mettant à jour
  `docs/observability/audit.md` et `deploy/grafana/pgate.json`.

## 4. Préparation de `pgate-cli` et `console/`

- **`crates/pgate-cli/src/store/profile.rs`** : remplacer le champ unique
  `pg: Option<PgEndpoint>` par une map d'endpoints par protocole (avec
  désérialisation rétrocompatible des anciens profils `~/.pgate`).
- **`crates/pgate-cli/src/db/`** : `pgate db ls` affiche une colonne `ENGINE`
  (et le champ `engine` en `--json`).
- **`crates/pgate-cli/src/query/`** : introduire un trait `QueryBackend` derrière
  l'implémentation `tokio-postgres` actuelle (`open`, `query`, `schema`,
  `close`), pour que `pgate db query`, `pgate db schema` et `pgate mcp` restent
  identiques quel que soit le moteur.
- **`console/`** : afficher le moteur en badge discret dans les vues Bases et
  Sessions.

## 5. Checklist de validation (fin de phase 1)

- [ ] `cargo fmt --all -- --check` et `cargo clippy --workspace --all-targets -- -D warnings`.
- [ ] `cargo test --workspace` (473+ tests existants verts, sans modifier les
      scénarios PG).
- [ ] `tests/e2e/run.sh` vert sur la stack Docker PostgreSQL + Keycloak.
- [ ] Aucun fichier source ne dépasse 300–400 lignes (`CLAUDE.md`).
- [ ] Un ancien `application.yaml` (sans `engine` ni `listeners`) démarre
      `pgated` sans avertissement ni changement de comportement.
