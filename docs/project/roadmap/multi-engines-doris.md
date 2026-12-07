# Phase 3 — Support Apache Doris (protocole MySQL)

Apache Doris expose son moteur SQL via le protocole filaire **MySQL** sur le port
Frontend (FE) `9030`. Implémenter ce moteur dans `engines/mysql/` donne le
support complet d'Apache Doris pour tous les clients SQL du marché, tout en
ouvrant la porte à MySQL, MariaDB, StarRocks et TiDB.

## 1. Handshake client → `pgated` (*server-first*)

Contrairement à PostgreSQL, MySQL est **server-first** : le client attend le
paquet d'accueil du serveur avant d'envoyer quoi que ce soit.

```text
TCP accept (optionnel : PROXY protocol v1/v2)
  ├─ pgated ──► Initial Handshake Packet v10 (CLIENT_SSL obligatoire, sel factice)
  ├─ client ──► SSLRequest (paquet 32 octets avec CLIENT_SSL)
  │              └─ si HandshakeResponse41 en clair ─► ERR_Packet (TLS obligatoire) + fermeture
  ├─ TLS mTLS (UserCa + KeyExchange)
  ├─ client ──► HandshakeResponse41 (username, database, capabilities, connect_attrs)
  ├─ pgated : vérification certificat, Locks, Memberships, Policy, StepUp
  ├─ pgated ──► connexion + auth vers Doris FE (:9030)
  ├─ pgated ──► OK_Packet (ou ERR_Packet en cas de refus)
  └─ relais binaire bidirectionnel (proxy/relay.rs)
```

### Points d'attention du handshake downstream

- **Identifiant de cible quand `-D` est absent** : en MySQL, un client peut se
  connecter sans nommer de base (`mysql -h ... -P ... -u alice`).
  - Si `database` est présent dans `HandshakeResponse41`, c'est la cible `pgate`
    et `username` est le rôle demandé (ou le nom de l'utilisateur pour le rôle
    par défaut).
  - Si `database` est vide, supporter la syntaxe `username = "<rôle>@<cible>"`
    (ou `"<cible>"` seul si un seul rôle), et retourner un `ERR_Packet` clair
    sinon. `pgate db connect` et `pgate db proxy` renseignent toujours les deux.
- **`application_name`** : lire `program_name` (et `_client_name`) dans les
  `connect_attrs` de `HandshakeResponse41` (quand `CLIENT_CONNECT_ATTRS` est
  présent) pour alimenter `SessionInfo.application_name` et la piste d'audit.
- **Plugin d'auth annoncé côté client** : le client `mysql` envoie une réponse
  d'auth même si `pgated` ne s'en sert pas (l'identité vient uniquement du
  certificat mTLS). Annoncer `mysql_native_password` dans le handshake
  synthétique et ignorer le champ `auth_response` du client permet de fonctionner
  avec tous les clients standards sans mot de passe (`--password=""` ou absent).

## 2. Connexion upstream `pgated` → Doris FE (`:9030`)

1. Ouverture TCP vers `host:port` (`connect_timeout_secs`, `TCP_NODELAY`).
2. Lecture de l'`Initial Handshake Packet` de Doris FE : extraction des flags de
   capacité, du sel d'authentification (20 octets = `auth_plugin_data_part_1` +
   `part_2`) et du nom du plugin.
3. Si `tls: verify-full` :
   - Vérifier que FE annonce `CLIENT_SSL`, envoyer `SSLRequest`, puis upgrade TLS
     avec `TargetTls` (et certificat éphémère signé par `pgate.database_ca` si
     `auth: cert`).
4. Envoi de `HandshakeResponse41` avec :
   - `username` = rôle accordé par la politique ;
   - `database` = `target.dbname` ;
   - `auth_response` calculé en **`mysql_native_password`** :
     `SHA1(password) XOR SHA1(salt || SHA1(SHA1(password)))` (~40 lignes de Rust,
     crate `sha1`, sans `libmysqlclient`).
   - *(Note : si un jour on supporte aussi MySQL 8+ standard, ajouter
     `caching_sha2_password` dans le même module d'auth upstream.)*
5. Gestion éventuelle d'un `AuthSwitchRequest` (`0xfe`), puis attente d'un
   `OK_Packet` (`0x00`). Toute `ERR_Packet` (`0xff`) d'authentification est
   remplacée par un message générique de `pgate` (même règle de non-fuite que
   PostgreSQL).

## 3. `QueryTap` et `Exchange` MySQL (`log_queries` et `record_sessions`)

Les paquets MySQL ont une en-tête de 4 octets : `payload_len` (entier 24 bits
little-endian) + `sequence_id` (1 octet). Les paquets de taille `0xffffff` se
poursuivent sur le paquet suivant.

### Flux client → serveur

| Commande | Octet | Traitement `pgate` |
|---|---|---|
| `COM_QUERY` | `0x03` | Extraire le texte SQL (borné à `log_queries_max_bytes`), émettre `StatementKind::Query`. |
| `COM_STMT_PREPARE` | `0x16` | Extraire le SQL préparé, le mémoriser en attente du `statement_id` renvoyé par le serveur, émettre `StatementKind::Parse`. |
| `COM_STMT_EXECUTE` | `0x17` | Lire uniquement les 4 octets de `statement_id` pour retrouver le SQL préparé et émettre `StatementKind::Execute`. **Sauter tout le reste du paquet** (les valeurs de paramètres liés ne sont jamais lues ni loggées). |
| `COM_STMT_CLOSE` | `0x19` | Retirer `statement_id` de la table des requêtes préparées (budget mémoire borné comme `PREPARED_BUDGET` sur PostgreSQL). |
| `COM_INIT_DB` | `0x02` | Optionnel : journaliser le changement de base (`USE <db>`) dans l'audit. |
| `COM_PING` / `COM_QUIT` | `0x0e` / `0x01` | Ignorés par `QueryTap`. |

### Flux serveur → client (pour `record_sessions`)

- `OK_Packet` (`0x00`) : `StatementOutcome::Ok { rows: Some(affected_rows), tag }`.
- `ERR_Packet` (`0xff`) : `StatementOutcome::Error { code, message }` (code
  numérique MySQL + SQLSTATE 5 caractères + message).
- ResultSet (réponse à un `SELECT` / `SHOW`) : lire le nombre de colonnes, sauter
  les définitions de colonnes et les paquets de lignes (en incrémentant un simple
  compteur `rows`, sans jamais copier le contenu des cellules), puis clôturer la
  requête sur le paquet `EOF`/`OK` final (attention au flag `CLIENT_DEPRECATE_EOF`).
- Pour `COM_STMT_PREPARE` : lire le `statement_id` (4 octets) dans le
  `COM_STMT_PREPARE_OK` pour associer les futurs `COM_STMT_EXECUTE`.

Comme sur PostgreSQL, si la machine à états perd la synchronisation (paquet
inattendu, protocole non suivi), elle passe en `lost` et cesse de suivre la
session sans jamais ralentir ni couper le relais.

## 4. CLI `pgate` pour Apache Doris

- **`pgate db connect <cible>`** :
  - Lance `mysql` (avec `exec` sous Unix) en passant `--host`, `--port`,
    `--user=<rôle>`, `--database=<cible>`, `--ssl-mode=VERIFY_IDENTITY`,
    `--ssl-cert`, `--ssl-key`, `--ssl-ca` (et en nettoyant `MYSQL_PWD` de
    l'environnement).
  - Si `mysql` est absent du `PATH`, message guidant vers `pgate db proxy`.
- **`pgate db proxy <cible> [--port 3306]`** :
  - Tunnel local en protocole MySQL clair (`127.0.0.1:<port>`).
  - Envoie un `Initial Handshake` local sans TLS, lit `HandshakeResponse41`,
    ouvre la connexion mTLS vers le listener MySQL de `pgated`, réécrit
    `username` et `database` vers la cible/rôle choisis (comme le tunnel PG),
    puis relaie les octets.
  - Rend immédiatement compatibles DBeaver, DataGrip, PyMySQL, JDBC, Go
    `go-sql-driver/mysql`, etc.
- **`pgate db env` et `pgate run`** :
  - Expose `MYSQL_HOST`, `MYSQL_TCP_PORT`, `MYSQL_DATABASE`, `MYSQL_USER`,
    `DATABASE_URL=mysql://<user>@127.0.0.1:<port>/<db>`.
- **`pgate db query`, `pgate db schema`, `pgate mcp`** :
  - Implémentation `MysqlBackend` du trait `QueryBackend` via un client MySQL
    léger branché sur le tunnel duplex en mémoire (`tokio::io::duplex`).
  - Introspection `db schema` : requêtes sur `information_schema.tables` et
    `information_schema.columns` (y compris colonnes clés/agrégation Doris si
    disponibles).
  - **Vigilance sécurité sur le mode `ReadOnly` (`db query` par défaut et `pgate
    mcp`)** : contrairement à PostgreSQL, Doris ne garantit pas l'interdiction
    d'écriture par une transaction `BEGIN READ ONLY`. Mesures à combiner :
    1. Exiger et documenter l'utilisation d'un **rôle Doris en lecture seule**
       (`SELECT_PRIV` uniquement) pour `pgate mcp` et les profils agents.
    2. Appliquer `SET query_timeout = <secs>` et `LIMIT` / lecture bornée à
       `rows + 1` côté client.
    3. Rejeter en défense en profondeur les requêtes multiples ou manifestement
       non-lecture en mode `ReadOnly` (sans jamais présenter ce filtre comme une
       frontière de sécurité suffisante à lui seul).

## 5. Limites connues et évolutions ultérieures

- **`USE db` / `SWITCH catalog`** : l'isolation repose sur les droits du rôle
  Doris (rappelé dans `docs/access/policy.md` et `docs/project/security.md`).
- **`KILL QUERY <connection_id>`** : le `connection_id` envoyé au client lors du
  handshake synthétique diffère de celui attribué ensuite par Doris FE. À noter
  dans la doc ; une réécriture ultérieure reste possible si le besoin apparaît.
- **Stream Load (`:8030`)** : hors périmètre de cette phase. Si nécessaire plus
  tard, ajouter un proxy HTTP dédié capable de réécrire les redirections `307`
  FE → BE ou de router directement les BE autorisés.
- **Généralisation MySQL / StarRocks / TiDB** : une fois la phase 3 en place,
  l'ajout d'`engine: mysql` ne demandera que le support de `caching_sha2_password`
  en upstream et les tests d'intégration dédiés.

## 6. Tests Phase 3

- **Unitaires (sans Docker)** : `tests/common/fake_mysql.rs` couvrant handshake
  *server-first*, refus du clair (`ERR_Packet`), mTLS, `mysql_native_password`,
  relais de requêtes et prepared statements, `QueryTap` / `Exchange` MySQL
  (fragmentation arbitraire des paquets, non-fuite des paramètres liés),
  révocation, `pgate db proxy` MySQL.
- **Intégration (Docker, `#[ignore]` + CI E2E)** : profil Docker Compose
  `doris` (image officielle `apache/doris` FE + BE ou conteneur all-in-one de
  test) avec TLS FE activé et rôles `demo_ro` / `demo_rw`.
