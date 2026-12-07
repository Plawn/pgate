# Phases 2 & 4 — Support ClickHouse

Le support ClickHouse est découpé en deux phases indépendantes :

- **Phase 2 : protocole HTTP(S) (`8123` / `8443`)** — priorité haute, couvre la
  plupart des usages (BI, Python, JDBC, JS, `dbt`, `curl`, `pgate db query`,
  `pgate mcp`).
- **Phase 4 : protocole Native TCP (`9000` / `9440`)** — ajoute le support de
  `clickhouse-client` et des pilotes natifs (`clickhouse-go`, `clickhouse-rs`).

---

## Phase 2 — ClickHouse HTTP(S) (`8123` / `8443`)

### 1. Listener HTTPS mTLS (`crates/pgate-proxy/src/engines/clickhouse/http/`)

- Listener dédié (ex. `pgate.listeners.clickhouse_http`, port `8443`), TLS
  obligatoire terminé par `pgated` avec vérification du certificat client via
  `UserCa` et profil `KeyExchange` (`prefer-pq` / `require-pq`).
- Serveur HTTP/1.1 + HTTP/2 en streaming (via `hyper`, déjà présent dans l'arbre
  de dépendances de `r2e` / `axum`).
- Support du PROXY protocol si `proxy_protocol: true`.

### 2. Résolution de la cible et du rôle

Deux modes d'adressage pour satisfaire à la fois les clients standards et les
outils qui ne permettent pas de personnaliser les en-têtes :

1. **En-têtes / paramètres ClickHouse standards** :
   - Cible : `X-ClickHouse-Database` ou query param `?database=<cible>`.
   - Rôle : `X-ClickHouse-User` ou query param `?user=<rôle>` (si absent, la
     politique choisit le rôle par défaut de l'identité, comme sur PostgreSQL).
2. **Préfixe de chemin** (pratique pour JDBC/HTTP simples) :
   - `/db/<cible>/` (le préfixe est retiré avant de transmettre à ClickHouse).
   - Utile lorsque la base logique dans ClickHouse diffère du nom de la cible
     dans `pgate` (`dbname` dans `DatabaseSettings`).

### 3. Nettoyage et authentification upstream

Avant de relayer la requête vers ClickHouse :

1. **Supprimer** tout secret envoyé par le client : `Authorization`,
   `X-ClickHouse-Key`, `X-ClickHouse-User`, et les paramètres `user` / `password`
   de la query string.
2. **Vérifier à chaque requête** : validité du certificat client, `Locks`,
   `Memberships`, `Policy`, `StepUp`.
3. **Injecter l'authentification upstream** :
   - `auth: password` : `X-ClickHouse-User: <rôle>` + `X-ClickHouse-Key: <mdp>`.
   - `auth: cert` : connexion TLS upstream présentant un certificat court signé
     par `pgate.database_ca` avec `CN=<rôle>`, correspondant à l'authentification
     native `IDENTIFIED WITH ssl_certificate CN '<rôle>'` de ClickHouse (aucun
     mot de passe stocké dans `pgated`).
   - Remplacer `database` par `target.dbname` quand il diffère du nom exposé.
4. **Réécrire les erreurs de refus** (`401` / `403` / `503`) dans un format texte
   clair avec code HTTP adapté (et sans exposer le mot de passe ni le vrai nom
   d'hôte upstream).

### 4. Streaming, sessions et révocation

- **Streaming intégral** : le corps de requête (`INSERT ... FORMAT TabSeparated`,
  Parquet, JSONEachRow…) et la réponse (`SELECT`) sont relayés en flux continu
  sans jamais accumuler le payload complet en mémoire.
- **Suivi dans `Sessions`** :
  - Chaque connexion mTLS active (ou requête en cours) est suivie dans le registre
    de sessions avec un `CancelToken` dédié, pour apparaître dans `pgate admin
    sessions` et compter dans `max_sessions`.
  - Si un administrateur verrouille l'identité ou appelle `sessions kill`, le
    stream en cours est interrompu immédiatement **et** `pgated` peut envoyer une
    requête best-effort `KILL QUERY WHERE query_id = '<id>' SYNC` vers
    ClickHouse pour stopper le calcul serveur.
- **Traçabilité côté ClickHouse** :
  - Générer un `query_id` si le client n'en fournit pas.
  - Injecter/enrichir `log_comment` (ex. JSON `{"pgate_user":"alice","pgate_sub":"...","pgate_session":"..."}`)
    afin que `system.query_log` côté ClickHouse porte l'identité humaine réelle.

### 5. `log_queries` et `record_sessions`

Beaucoup plus direct qu'un parseur de trames TCP :

- **Extraction du SQL** :
  - Si `?query=` est présent, c'est le texte de la requête (le corps POST porte
    alors les données d'un `INSERT` et **n'est pas lu** pour l'audit).
  - Sinon (requête dans le corps POST), copier un préfixe borné à
    `log_queries_max_bytes` via un wrapper de stream *tee* léger ; si le SQL
    contient `FORMAT <fmt>` suivi de données, couper le journal au niveau de la
    clause `FORMAT` pour ne pas journaliser de lignes de données.
- **Enregistrement S3 (`RecordedStatement`)** :
  - Début : horodatage à la réception de la requête.
  - Fin : durée mesurée à la fin du flux de réponse ; statut `Ok` avec nombre de
    lignes lu dans l'en-tête `X-ClickHouse-Summary` (`read_rows` / `written_rows`)
    ou `Error` avec `X-ClickHouse-Exception-Code` et début du message d'erreur
    (borné).

### 6. CLI `pgate` pour ClickHouse HTTP(S)

- **`pgate db proxy <cible> [--port 8123]`** :
  - Ouvre un serveur HTTP **local sans TLS** sur `127.0.0.1:<port>`.
  - Chaque requête reçue est relayée en HTTPS mTLS vers le listener ClickHouse de
    `pgated` avec le certificat courant de `~/.pgate` (relu à chaque connexion,
    comme le tunnel PG) et la cible/rôle forcés.
  - Permet d'utiliser DBeaver, DataGrip, `clickhouse-connect`, Grafana, `curl` et
    `dbt` sans aucune configuration de certificat côté client.
- **`pgate db env` et `pgate run`** :
  - Expose `CLICKHOUSE_HOST`, `CLICKHOUSE_PORT`, `CLICKHOUSE_DATABASE`,
    `CLICKHOUSE_USER`, `CLICKHOUSE_URL` (et pour `pgate run`, pointe vers le
    tunnel local éphémère).
- **`pgate db query`, `pgate db schema`, `pgate mcp`** :
  - Implémentation `ClickHouseHttpBackend` du trait `QueryBackend` :
    - Exécution via HTTP avec `FORMAT JSONCompact` (typage des colonnes + lignes
      propres pour `render.rs` et `--json`).
    - Mode lecture seule (`Mode::ReadOnly`, défaut de `db query` et forcé par
      `pgate mcp`) : ajout du paramètre ClickHouse **`readonly=1`** (refuse toute
      DDL/DML et tout changement de paramètre côté serveur).
    - Garde-fous natifs : `max_execution_time=<timeout>`,
      `max_result_rows=<rows+1>`, `result_overflow_mode=break`.
    - Introspection `db schema` : requêtes sur `system.tables` et
      `system.columns` (moteur de table, clés de tri/partition, types, commentaires).

### 7. Tests Phase 2

- **Unitaires (sans Docker)** : `tests/common/fake_clickhouse_http.rs` vérifiant
  mTLS, strip des headers client, injection upstream (`password` et `cert`),
  streaming d'un gros corps, `log_queries` (pas de données `INSERT` loggées),
  `record_sessions` (`X-ClickHouse-Summary`), `log_comment`, révocation en vol,
  tunnel `pgate db proxy` et `pgate mcp` (`readonly=1`).
- **Intégration (Docker, `#[ignore]` + CI E2E)** : service
  `clickhouse/clickhouse-server` dans `docker-compose.yml` (profil `clickhouse`)
  avec TLS activé, rôle `demo_ro` / `demo_rw` et authentification `ssl_certificate`.

---

## Phase 4 — ClickHouse Native TCP (`9000` / `9440`)

À lancer lorsque le besoin de `clickhouse-client` ou de pilotes natifs
(`clickhouse-go`, `clickhouse-rs`, C++) se présente.

### Phase 4a — Handshake mTLS et relais binaire

1. Listener dédié (`pgate.listeners.clickhouse_native`, port `9440`), TLS direct
   obligatoire avec vérification `UserCa`.
2. Lecture du `ClientHello` (type `0`, encodage varint LEB128 : `client_name`,
   `version_major`, `version_minor`, `tcp_protocol_revision`, `default_database`,
   `username`, `password`, puis champs additionnels selon `revision`).
3. `client_name` alimente `application_name` dans `Sessions` et l'audit.
4. Autorisation via le socle `proxy/authorize.rs`.
5. Connexion TCP/TLS vers ClickHouse (`9440` ou `9000`), réécriture du
   `ClientHello` avec le rôle accordé + mot de passe upstream (ou certificat
   `pgate.database_ca` pour `SSL_CERT`) + `target.dbname`.
6. Lecture du `ServerHello` (type `0`) ou `Exception` (type `2`), transmission au
   client, puis bascule sur `proxy/relay.rs`.
7. CLI :
   - `pgate db connect <cible>` lance `clickhouse-client --secure` avec les
     options de certificat/CA (ou passe par un tunnel local si la version du
     client ne supporte pas les chemins directement).
   - `pgate db proxy <cible> --protocol native` ouvre un tunnel TCP clair local
     qui réécrit `ClientHello` et connecte en mTLS à `pgated`.

### Phase 4b — `log_queries` et `record_sessions` sur Native TCP

Défi technique principal : le protocole Native TCP dépend de la révision
négociée `R = min(client_rev, server_rev)`.

- Suivre la révision `R` au moment du handshake (`ClientHello` / `ServerHello`),
  ainsi que l'éventuel paquet `Addendum` (`R >= 54458`).
- Écrire un `ClickHouseNativeExchange` (implémentant `ProtocolExchange`) qui :
  - Décode le paquet client `Query` (`1`) : saute `query_id`, `ClientInfo`,
    `Settings` (format dépendant de `R`), `interserver_secret`, `stage`,
    `compression`, puis extrait la chaîne SQL (bornée à `max_bytes`).
  - Saute les paquets `Data` (`2`) sans décompresser les blocs colonnes (en
    respectant le framing de compression LZ4/ZSTD du protocole, sinon passage en
    état `lost` proprement comme sur PostgreSQL).
  - Corrèle côté serveur avec `Progress` (`3`, compteur de lignes), `EndOfStream`
    (`5`) et `Exception` (`2`, code + message).
- Conserver l'invariant `pgate` : un flux non reconnu bascule le `Recorder` en
  `lost` (`recording_lost`) sans jamais bloquer ni casser le relais.
