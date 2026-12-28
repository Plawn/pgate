# MySQL, ClickHouse, Apache Doris et SDK Rust

`pyled` associe une cible logique à un moteur, un compte amont et une base
initiale. Une règle de groupe autorise un couple cible/rôle. Le moteur amont
doit restreindre ce que ce rôle peut lire et modifier, y compris via `USE`
et les noms qualifiés. Utiliser des comptes distincts si deux bases doivent
être isolées.

| Moteur | Clé de `listeners` | Port pyled par défaut | Port amont habituel | Port local de `db proxy` |
|---|---|---:|---|---:|
| PostgreSQL | `postgres` | 6432 | 5432 | 5433 |
| MySQL 8.0 | `mysql` | 6306 | 3306 | 3306 |
| Apache Doris FE | `mysql` | 6306 | 9030 | 3306 |
| ClickHouse HTTPS | `clickhouse_http` | 8443 | 8443 (8123 sans TLS) | 8123 |
| ClickHouse Native | `clickhouse_native` | 9440 | `native_port` explicite | 9000 |

## Configuration

Extrait à fusionner avec les paramètres habituels de CA, OIDC et de stockage.
Si `tls_cert` et `tls_key` sont tous deux absents, le port reprend la paire
de `listeners.postgres` ou, à défaut, de `listener`. Il hérite alors aussi
de `tls_ca` si elle est absente.
Déclarer `public_host` et `public_port` sur chaque listener publié à une autre
adresse. La configuration historique `listener` reste celle de PostgreSQL.
Une cible sans `engine` est PostgreSQL. Les mêmes réglages s'appliquent aux
[bases déclarées dans une instance](../deploy/databases.md).

```yaml
pyle:
  listener:
    listen: "0.0.0.0:6432"
    tls_cert: /run/secrets/gateway.crt
    tls_key: /run/secrets/gateway.key
    tls_ca: /run/secrets/gateway-ca.crt
  listeners:
    mysql:
      listen: "0.0.0.0:6306"
    clickhouse_http:
      listen: "0.0.0.0:8443"
  databases:
    events:
      engine: clickhouse
      host: ch.internal
      dbname: analytics
      tls: verify-full
      tls_ca: /run/secrets/upstream-ca.crt
      auth: password
      roles:
        analyst:
          password: ${CH_PASSWORD}
    warehouse:
      engine: doris
      host: fe.internal
      dbname: sales
      tls: verify-full
      tls_ca: /run/secrets/upstream-ca.crt
      auth: password
      roles:
        reporting:
          password: ${DORIS_PASSWORD}
          read_only: true
  policy:
    rules:
      - {group: analysts, database: events, roles: [analyst]}
      - {group: analysts, database: warehouse, roles: [reporting]}
```

Le client présente toujours son certificat mTLS à pyled. Le réglage `tls`
d'une base concerne le trajet pyled → moteur. `verify-full` est la valeur
par défaut. `disable` est destiné aux environnements de test isolés.
ClickHouse HTTP accepte aussi `auth: cert` avec la CA de base configurée.
Pour [MySQL 8.0](../usage/compatibility.md#mysql-80), utiliser `engine: mysql`,
`tls: verify-full` et un compte `caching_sha2_password` sur la cible.
Le listener est commun à MySQL et Doris. Chaque cible conserve son moteur.
Doris utilise `mysql_native_password`. Ne pas configurer un compte qui
dépend d'un autre mécanisme d'authentification.

Pour ajouter Native, déclarer `listeners.clickhouse_native.listen` et
`databases.events.native_port: 9440`. Le listener HTTP reste nécessaire.
Native réécrit le Hello puis relaie les blocs binaires. Il exige un compte
avec mot de passe. Le démarrage échoue si `log_queries` ou `record_sessions`
est activé sur cette cible, car le relais Native ne décode pas les requêtes.

## Utilisation

```sh
pyle login
pyle db ls
pyle db query events --role analyst 'SELECT currentDatabase()'
pyle db schema warehouse --role reporting
pyle db connect warehouse --role reporting
pyle db proxy events --role analyst --port 0
pyle db proxy events --role analyst --native
```

Après une évolution des ports ou des CA, renouveler la connexion avec
`pyle login`. `db connect` ouvre psql, mysql ou un tunnel HTTP ClickHouse.
`db proxy` exige le mot de passe aléatoire affiché à l'ouverture du tunnel.
Avec un [profil protégé](../usage/cli.md#ce-qui-est-stocké), les pilotes
passent par un tunnel et pyle signe les échanges mTLS. `db env` est réservé
aux profils explicitement créés et utilisés avec `PYLE_KEY_STORE=file`.

Pour `db query` et MCP, ClickHouse utilise `readonly=1` et JSONCompact.
Omettre toute clause FORMAT dans la requête. Sur Doris et MySQL, les requêtes libres
en lecture seule nécessitent `read_only: true` **et** un compte dédié dont
`SHOW GRANTS` permet de vérifier les droits de lecture directs. Les rôles
hérités et les droits non reconnus entraînent un refus. Le marqueur
`read_only` ne modifie aucun droit du moteur. Seule la CLI accepte `--write`.
L'introspection de ces moteurs couvre les tables, vues et colonnes de la
base courante. Elle ne reconstruit pas les index ni les contraintes.

## Sessions et audit

`GET /api/v1/proxy` annonce `endpoints` par protocole et conserve les champs
historiques PostgreSQL. `GET /api/v1/databases` expose `engine` et `protocols`
pour chaque cible autorisée. La migration 0008 conserve les anciennes sessions
sous PostgreSQL. Les anciens enregistrements se lisent avec le même défaut.

Chaque requête HTTP vérifie l'accès jusqu'à la fin du corps de réponse.
L'identifiant de session ClickHouse est isolé par certificat, identité, cible
et rôle. En cas d'interruption, la passerelle tente un `KILL QUERY` avec le
même compte. Sa réussite dépend des droits amont. Pour Doris et MySQL, une connexion
correspond à une session. Seuls les modèles SQL des requêtes préparées
sont observés. Les valeurs littérales dans le texte SQL peuvent figurer dans
les journaux. Les données INSERT ClickHouse sont omises et les résultats
opaques ou interrompus peuvent rester marqués comme inachevés.

Les nouveaux événements sont `db_session_start`, `db_session_end` et
`db_query`. PostgreSQL conserve ses événements `pg_*`. Les séries
`pyle_db_sessions_active` et `pyle_db_sessions_opened_total` portent les
labels `database`, `engine` et `protocol`.

## SDK et développement

`pyle-client` s'intègre sans lancer la CLI. `PyleClient::saved` réutilise
un profil. `begin_login` et `Login::complete` pilotent la connexion navigateur.
`session` actualise les accès et renouvelle un certificat proche de son
expiration. `Session::request` demande un accès temporaire et
`Session::requests` liste les demandes de l’utilisateur. `PyleClient::logout`
tente de révoquer le jeton de renouvellement puis supprime le profil local
partagé avec la CLI. Les sessions de base de données déjà ouvertes restent
actives jusqu’à leur fermeture ou à la révocation de leur accès. Utiliser
`connect` ou `connect_via` pour un port privé avec mot de passe aléatoire.
`Session::direct` exige un profil fichier et `PYLE_KEY_STORE=file`.
Conserver le garde `Connection` aussi longtemps que le pool du pilote.
La suppression du garde ferme le relais.

[db-kit](https://github.com/Plawn/db-kit) fournit `db-core`, `db-catalog`
et `db-protocol` par Git. Cargo récupère la révision indiquée dans le
`Cargo.toml` du workspace. Aucune copie locale de db-kit n'est nécessaire.

Pour mettre à jour les crates, modifier ensemble les trois références `rev`
de pyle et celle de `db-core` dans `hodl-core`, puis actualiser les deux
`Cargo.lock`. Hodl et le SDK doivent partager la même révision pour que
leurs types Rust restent identiques. Si db-kit est cloné localement,
`sh scripts/check-db-kit.sh ../db-kit` compare son commit aux dépendances
verrouillées de pyle.

`bash tests/e2e/engines.sh` prépare deux conteneurs temporaires sur des ports
locaux, exécute la CLI et les tests de transport puis arrête les conteneurs.
Les tests utilisent une CA éphémère et un profil isolé. Ils n'exigent pas
Keycloak et ne remplacent pas le scénario SSO complet de `tests/e2e/run.sh`.

Avec `GATEWAY_TEST=1 bash tests/e2e/engines.sh`, le test ajoute Keycloak,
PostgreSQL, MinIO et deux instances de pyled. Sur les trois moteurs, il
vérifie la lecture d’un enregistrement S3 et la fermeture d’une session
depuis la seconde instance. Pour tester aussi les pools de pilotes du
bureau, définir `HODL_APP` sur le chemin absolu de `hodl/app`. Le test
utilise le SDK verrouillé par Hodl. Il n’ouvre aucune fenêtre et n’utilise
que des profils temporaires.

Les pilotes Python peuvent se connecter directement aux listeners mTLS
du même scénario, avec un profil fichier de test distinct du profil protégé. Psycopg et
PyMySQL vérifient la base obtenue. Le pilote ClickHouse lit 100 000 lignes
en Native avec et sans compression LZ4 sur une cible dédiée sans audit SQL.

```sh
venv=$(mktemp -d)
python3.12 -m venv "$venv"
"$venv/bin/python" -m pip install -r tests/e2e/clients/direct-requirements.txt
PYLE_DRIVER_PYTHON="$venv/bin/python" GATEWAY_TEST=1 bash tests/e2e/engines.sh
```
