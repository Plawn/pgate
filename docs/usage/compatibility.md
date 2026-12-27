# Compatibilité des clients PostgreSQL et MySQL

`pyled` ne réécrit rien : une fois la session ouverte, il relaie les octets
entre le client et la base. Ce qui peut différer d'un client à l'autre, c'est
l'ouverture (TLS, certificat client, paquet de démarrage) et l'annulation de
requête. Cette page dit ce qui est vérifié, comment, et ce qui ne marche pas.

## Ce qui est vérifié

La suite `tests/e2e/run.sh` tourne en CI à chaque push (job *end to end*) :
vrais binaires `pyled` et `pyle`, Keycloak et PostgreSQL 17 de
`docker-compose.yml`, connexion des utilisateurs par `pyle login` (curl joue
le navigateur). Chaque client passe deux fois : en direct sur le port de
`pyled` avec un profil de test `PYLE_KEY_STORE=file` (mTLS, `verify-full`), puis à
travers le tunnel `pyle db proxy` (mot de passe temporaire, sans TLS local).
La même suite joue les refus ci-dessous, puis ce qui n'est pas un client :
le rejeu d'une session enregistrée, une base qui demande un login plus fort,
la console web et ce que son jeton peut lire, `pyle db query` et
`db schema`, `pyle run`, `pyle mcp`.

| client | version testée | direct (mTLS) | tunnel | remarques |
|---|---|---|---|---|
| psql, `pg_dump`, `pg_restore` (libpq) | 17 | oui | oui | `PGOPTIONS` transmis |
| pgjdbc — DBeaver, DataGrip, applications JVM | 42.7.15 | oui | oui | clé en PKCS#8 DER, voir les limitations |
| tokio-postgres (Rust) | 0.7 | oui | oui | TLS par rustls |
| sqlx (Rust) | 0.9 | oui | oui | pas d'annulation dans sqlx |
| node-postgres (`pg`) | 8.23 | oui | oui | COPY par `pg-copy-streams` |
| psycopg 3 (Python, libpq) | 3.3 | oui | oui | |
| pgx (Go) | 5.13 | oui | oui | lit les variables `PG*` |

Pour chaque client et chaque mode, les mêmes scénarios :

| scénario | ce qui est fait |
|---|---|
| requête simple | protocole simple (`Query`) |
| requêtes préparées | protocole étendu, instruction nommée réutilisée plusieurs fois |
| transactions | `ROLLBACK` puis `COMMIT`, et ce qu'il en reste |
| `COPY` | 200 000 lignes envoyées (`COPY … FROM STDIN`), puis relues (`COPY … TO STDOUT`) |
| `LISTEN` / `NOTIFY` | notification reçue sur une session au repos, émise par une autre |
| annulation | `pg_sleep(30)` annulé au bout d'une seconde, erreur `57014` |
| `pg_dump` / `pg_restore` | psql seulement : table sauvegardée, supprimée, restaurée |

Les clients graphiques ne sont pas pilotés : DBeaver et DataGrip sont couverts
par leur pilote, pgjdbc. pgAdmin (psycopg) et les autres clients à libpq le
sont par psql et psycopg.

## Refus vérifiés

Joués avec psql contre le même `pyled` ; à chaque fois la connexion doit
échouer, et le message dire pourquoi.

| situation | ce que voit le client |
|---|---|
| pas de certificat | `a client certificate is required`, avec la marche à suivre |
| certificat signé par une autre CA | `the client certificate is not a valid pyle certificate` |
| base non accordée à ses groupes, ou inconnue | `… is not allowed to connect to database …` |
| rôle non accordé | `… is not allowed to connect to database … as role …` |
| verrou posé pendant une session | la session est fermée en quelques secondes, avec le motif du verrou ; les suivantes sont refusées (`this identity is locked`) jusqu'à `pyle admin unlock` |
| certificat qui expire pendant une session | la session est fermée à l'échéance : `your pyle certificate has expired` |
| certificat expiré | `your pyle certificate has expired` |
| rôle demandé pour un temps ([Accès temporaire sur demande](../access/access-requests.md)) | refusé tant que la demande n'est pas approuvée, et jamais par son auteur ; ouvert après l'accord d'un approbateur ; la session est fermée à l'échéance (`your temporary access to this database has expired`) et le rôle refusé ensuite |

Une base inconnue et une base non accordée donnent le même message : on
n'apprend pas quelles bases existent.

## Charge

`pgbench -S` (lectures par clé primaire, facteur 5), depuis un conteneur, vers
PostgreSQL directement (TLS, mot de passe) puis à travers `pyled` (mTLS).
Chiffres indicatifs, relevés sur un poste de développement (macOS, Docker
Desktop, tout sur la même machine) — c'est l'écart qui compte, pas la valeur.

| cible | sessions | latence moyenne | transactions/s | ouverture de toutes les sessions |
|---|---|---|---|---|
| PostgreSQL direct | 8 | 1,01 ms | 7 920 | 40 ms |
| à travers `pyled` | 8 | 1,17 ms | 6 830 | 38 ms |
| PostgreSQL direct | 300 | 13,7 ms | 21 960 | 1,45 s |
| à travers `pyled` | 300 | 15,0 ms | 19 970 | 0,77 s |

Ce que ça dit :

- le relais coûte de l'ordre de 0,15 ms par requête à 8 sessions, et 10 % de
  débit à 300 sessions : un saut réseau et un chiffrement de plus, rien qui
  dépende du nombre de sessions ;
- 300 sessions simultanées tiennent sans refus ni erreur, et s'ouvrent aussi
  vite qu'en direct (la vérification du certificat et de la politique ne se
  voit pas à côté de l'authentification de PostgreSQL) ;
- `pyled` ne met pas les connexions en commun : 300 sessions clientes font
  300 connexions à la base, à prévoir dans son `max_connections`.

La suite refait la mesure à chaque passage (`E2E_SESSIONS` pour le nombre de
sessions) et l'écrit dans son rapport ; elle échoue si une session est refusée
ou si une transaction échoue, pas sur un seuil de latence.

## Limitations connues

- **pgjdbc veut la clé en PKCS#8 DER** quand il se connecte en direct :
  `openssl pkcs8 -topk8 -nocrypt -outform DER -in key.pem -out key.pk8`.
- **À travers le tunnel, le client ne chiffre pas** (`sslmode=disable`) et
  présente le mot de passe temporaire. `pyle db proxy` porte le certificat.
  Un client qui impose TLS ne passe pas par le tunnel.
- **sqlx n'annule pas de requête** : la bibliothèque n'a pas d'appel pour ça.
- **Une session ne survit pas à son certificat** (8 h par défaut) : un
  `pg_dump` ou un traitement plus long est coupé à l'échéance. Se reconnecter
  (`pyle login`) avant de le lancer.
- **Pas de mise en commun ni de répartition** : une session cliente, une
  connexion à la base.
- **Aucun client de la suite ne négocie l'échange de clés hybride en
  direct** avec les versions testées : ils passent en classique, ce que le
  défaut `prefer-pq` accepte. Seul le CLI `pyle` (tunnel compris) négocie
  `X25519MLKEM768`. Sous `tls_key_exchange: require-pq`, un client en direct
  doit être lié à OpenSSL 3.5 ou plus récent
  ([Échange de clés post-quantique](../connections/post-quantum.md)).
- **Non testés** : le protocole de réplication (`replication=database`),
  GSSAPI, SCRAM avec `channel_binding=require` (le client ne s'authentifie
  pas par mot de passe auprès de `pyled`), la négociation TLS directe de
  PostgreSQL 17 (`sslnegotiation=direct`).

## Lancer la suite

```sh
dev/gen-certs.sh            # une fois
tests/e2e/run.sh            # ~10 min la première fois (images, pilotes)
E2E_CLIENTS="psql pgx" E2E_SKIP="load" tests/e2e/run.sh
```

| Variable | Effet |
|---|---|
| `E2E_CLIENTS` | les clients à jouer ; par défaut tous ceux du tableau |
| `E2E_SKIP` | les parties à sauter, parmi `security`, `cli-agent`, `cli-run`, `mcp`, `load` |
| `E2E_SESSIONS` | le nombre de sessions tenues à la fois par le test de charge |
| `E2E_CARGO_PROFILE` | le profil de compilation des binaires (`release` par défaut, `dev` pour aller vite) |
| `E2E_KEEP=1` | laisse `pyled` et le tunnel tourner à la fin, pour regarder |
| `E2E_WORK` | le répertoire de travail (`target/e2e`) |

Il faut docker (compose v2), cargo, curl, openssl et python3, et la console
construite (`bun install && bun run build` dans `console/`) pour que sa page
soit celle qu'attend la suite. Les clients non
Rust tournent dans des conteneurs et y téléchargent leur pilote ; ils
joignent `pyled`, lancé sur l'hôte, par `host.docker.internal`. La suite crée
sur la base cible une base `e2e` et un rôle `e2e_rw`, et sa propre base
d'état `pyle_e2e` : elle ne touche ni à `demo` ni à l'état de développement.
Elle enregistre les sessions de `demo` dans le bucket `pyle-e2e-recordings`
du MinIO de `docker-compose.yml`, créé par `dev/minio-bucket.sh`.
Le rapport est dans `target/e2e/report.md`, les sorties de chaque client dans
`target/e2e/out/`.

Ajouter un client : un répertoire dans `tests/e2e/clients/`, qui lit les
variables `PG*` (et `E2E_PREFIX`, préfixe de ses tables) et écrit une ligne
`RESULT <scénario> ok|fail|skip <détail>` par scénario ; puis son image et sa
commande dans `client_image` et `client_command` de `run.sh`.


## MySQL 8.0

Le moteur `mysql` partage le port client MySQL de Doris. Le catalogue
détermine le moteur de la cible. La passerelle exige une connexion TLS
vérifiée vers MySQL et un compte `caching_sha2_password`. Exemple de
cible sous `pyle.databases` avec le listener `mysql` activé.

```yaml
analytics:
  engine: mysql
  host: mysql.internal
  dbname: demo
  tls: verify-full
  tls_ca: /etc/pyle/mysql-ca.pem
  roles:
    demo_ro:
      password: ${MYSQL_UPSTREAM_PASSWORD}
      read_only: true
```

Attribuer le seul privilège SELECT au compte côté serveur. Pour une requête
en lecture seule, la CLI exige aussi `read_only` et rejette les privilèges
supplémentaires ou les rôles hérités signalés par `SHOW GRANTS`. Les
privilèges du moteur limitent les changements de base et les effets des
requêtes. L’option `strict_audit` reste réservée à PostgreSQL.

`bash tests/e2e/mysql.sh` vérifie sur MySQL 8.0 les accès SQLx par le tunnel
du SDK, le secret local, la commande de requête et le schéma de la CLI,
la préparation, le refus d’écriture et la révocation. Les autres versions,
MariaDB et les autres plugins d’authentification restent à qualifier.
