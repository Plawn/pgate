# Enregistrement des sessions

Pour les bases qui le demandent, `pyled` garde ce que chaque session a
exécuté et comment la base a répondu : les requêtes dans l'ordre, l'heure,
la durée, le statut, le nombre de lignes. L'enregistrement va dans un bucket
S3 sous Object Lock, où personne ne le modifie ni ne le supprime avant son
terme, et se relit avec `pyle admin replay`.

```console
$ pyle admin replay --session 8235ee99bb58
Session 8235ee99bb58: alice on app as app_rw, from 10.0.3.17:51324, opened 2026-12-03 09:14:02Z (instance pyled-1).
#  AT                    TOOK   KIND     RESULT       STATEMENT
1  2026-12-03 09:14:05Z  3 ms   query    SELECT 12    select id, state from orders where state = 'late'
2  2026-12-03 09:14:31Z  41 ms  execute  UPDATE 1     update orders set state = $1 where id = $2
3  2026-12-03 09:14:40Z  1 ms   query    ERROR 42P01  select * from order  -- relation "order" does not exist
Ended 2026-12-03 09:15:10Z: closed; 3 statements, 0 not recorded.
```

Le [journal des requêtes](audit.md#journal-des-requêtes) dit ce qui a été
envoyé ; l'enregistrement dit en plus ce que la base en a fait, et le garde
hors de portée de ceux qui administrent `pyled`.

## Ce qui est enregistré

**Le texte des requêtes peut contenir des données sensibles.** C'est le même
avertissement que pour le journal des requêtes :

- les valeurs des paramètres liés (`$1`, `$2`…) ne sont jamais lues, ni
  copiées : seul leur nombre est compté ;
- les résultats ne sont pas enregistrés : seulement le tag de la commande
  (`SELECT 12`, `UPDATE 1`) et le nombre de lignes ; les données d'un `COPY`
  non plus ;
- mais ce qui est écrit dans le SQL lui-même est gardé tel quel :
  `WHERE email = 'a@b.c'`, `ALTER ROLE … PASSWORD '…'`, les littéraux d'un
  `INSERT` ;
- le message d'erreur de la base est gardé, et PostgreSQL y cite parfois une
  valeur (`Key (email)=(a@b.c) already exists`).

Avant d'activer : restreindre la lecture du bucket à ceux qui peuvent voir
ces données, et se souvenir qu'en mode `compliance` rien ne s'efface avant
la fin de la rétention, pas même à la demande de la personne concernée.

Une requête plus longue que `max_statement_bytes` (16 Kio) est coupée et
marquée `truncated`.

## Activer

Un bucket créé **avec Object Lock** (il ne s'active pas après coup sur tous
les services), puis :

```yaml
pyle:
  recording:
    bucket: acme-pyle-recordings     # PYLE_RECORDING_BUCKET dans l'image
    prefix: prod/                     # facultatif
    object_lock: compliance           # ou governance, bucket-default
    retention_days: 365
  databases:
    app:
      host: pg-app.internal
      tls_ca: /etc/pyle/app-ca.crt
      record_sessions: true           # false par défaut
```

`pyled` signe ses appels avec les identifiants AWS de la chaîne standard
(variables d'environnement, rôle de la tâche ou de l'instance, profil), ceux
d'[`auth: rds-iam`](../connections/upstream-rds-iam.md) ; jamais de ce fichier. Il lui
faut, sur ce bucket et ce préfixe :

| Action | Pour |
|---|---|
| `s3:PutObject`, `s3:PutObjectRetention` | écrire un segment et son verrou |
| `s3:ListBucket`, `s3:GetObject` | `pyle admin replay` |
| `s3:GetBucketObjectLockConfiguration` | la vérification au démarrage |

Et rien d'autre : ni `s3:DeleteObject`, ni
`s3:BypassGovernanceRetention`.

| `object_lock` | Ce que `pyled` demande pour chaque segment |
|---|---|
| `compliance` (défaut) | verrou jusqu'à `retention_days` ; personne ne le raccourcit, pas même le compte racine |
| `governance` | le même, sauf pour qui détient `s3:BypassGovernanceRetention` |
| `bucket-default` | rien : la rétention par défaut du bucket s'applique, s'il en a une ; `retention_days` n'est pas utilisé |

La région est `recording.region`, sinon celle de l'environnement
(`AWS_REGION`…). Pour un autre service qu'Amazon S3 (MinIO, Ceph…),
`recording.endpoint` donne son adresse ; le bucket est alors dans le chemin.

Au démarrage, `pyled` refuse de partir si une base demande
`record_sessions` sans `recording.bucket`, si le nom du bucket ou le préfixe
ne sont pas valides, ou si aucune région n'est connue et qu'il n'y a pas
d'`endpoint` (avec un `endpoint`, la région par défaut est `us-east-1`). Un bucket sans Object
Lock, ou qu'on ne peut pas interroger, n'est qu'un avertissement dans les
logs : les segments perdus seront comptés ensuite.

Toutes les clés : [Configuration de référence](../deploy/configuration.md#pylerecording--enregistrement-des-sessions).

## Relire

```sh
pyle admin audit --user alice --since 24h --event pg_session_start
pyle admin replay --session <id>
pyle admin replay --session <id> --json      # une ligne JSON par ligne d'enregistrement
```

Réservé au rôle `pyle-admin`. L'identifiant est le `session` de la piste
d'audit et de `pyle admin sessions` : `pg_session_start` porte
`recorded=true` quand la session est enregistrée, et chaque lecture laisse
un événement `recording_read` avec son auteur.

Une session encore ouverte se relit jusqu'à son dernier segment écrit (dix
secondes de retard au plus, `flush_secs`) ; la relecture le dit : *No end in
the recording*.

| `KIND` | Sens |
|---|---|
| `query` | protocole simple : le texte tel qu'envoyé, qui peut contenir plusieurs commandes (le résultat est celui de la dernière) |
| `execute` | requête préparée exécutée avec ses paramètres |
| `parse`, `bind` | requête préparée refusée à sa préparation, ou à la liaison de ses paramètres |
| `sync` | fin d'un échange dont le commit implicite échoue ; pas de texte |
| `function_call` | fonction appelée par son identifiant ; pas de texte |

| `RESULT` | Sens |
|---|---|
| un tag (`SELECT 12`) | la commande a abouti |
| `N rows, suspended` | le client a lu N lignes d'un portail sans aller au bout |
| `ERROR <sqlstate>` | refusée ; le message de la base suit le texte |
| `unfinished` | la session s'est terminée avant la réponse |
| `LOST` | des requêtes exécutées mais pas enregistrées ([ci-dessous](#ce-qui-peut-manquer)) |

## Dans le bucket

```
<prefix>sessions/<session>/000000.jsonl.gz
<prefix>sessions/<session>/000001.jsonl.gz
```

Un segment est écrit quand il atteint `segment_bytes` (1 Mio, mesuré avant
compression) ou toutes les `flush_secs` (10 s), et le dernier à la fin de la
session. Chaque segment est du JSON Lines compressé en gzip, lisible sans
`pyled` :

```jsonl
{"type":"start","resource_kind":"database","engine":"postgres","protocol":"postgres","session":"8235ee99bb58","sub":"8f1c…","username":"alice","database":"app","role":"app_rw","client_addr":"10.0.3.17:51324","started_at_ms":1796289242000,"instance":"pyled-1"}
{"type":"statement","seq":1,"at_ms":1796289245120,"duration_ms":3,"kind":"query","statement":"select id, state from orders where state = 'late'","status":"ok","tag":"SELECT 12","rows":12}
{"type":"statement","seq":3,"at_ms":1796289280004,"duration_ms":1,"kind":"query","statement":"select * from order","status":"error","code":"42P01","message":"relation \"order\" does not exist"}
{"type":"lost","at_ms":1796289290000,"statements":4,"reason":"queue_full"}
{"type":"end","ended_at_ms":1796289310000,"reason":"closed","statements":7,"lost":4}
```

`reason` de `end` est celui de `pg_session_end`, ou `abandoned` quand
`pyled` s'est arrêté sans que la session ait pu finir. Les lignes d'une
session sont dans l'ordre où la base a répondu.

## Ce qui peut manquer

L'enregistrement ne retient jamais le relais : une requête n'est ni retardée
ni refusée parce qu'elle n'a pas pu être enregistrée, et une session s'ouvre
même si le bucket est injoignable. Ce choix a un prix, toujours visible :

| `reason` | Cause | Trace |
|---|---|---|
| `queue_full` | la session produit plus vite que l'archive n'écrit : plus de `queue_statements` (4096) requêtes en attente | ligne `lost` dans l'enregistrement, `recording_lost`, `pyle_recording_dropped_total{reason="queue_full"}` |
| `archive` | un segment n'a pas pu être écrit : après deux nouveaux essais (1 s, 4 s) si l'archive ne répondait pas (30 s par appel) ou répondait 5xx, 408 ou 429, tout de suite si elle a refusé (403, bucket absent) | les mêmes, avec `detail` ; la ligne `lost` est dans le segment suivant |
| `not_followed` | `pyled` a perdu le fil du protocole (flux incohérent, client qui empile sans fin sans lire) : la suite de la session n'est pas enregistrée | ligne `lost` avec `statements: 0`, `recording_lost`, `pyle_recording_unfollowed_total` |

À la fin d'une session, `recording_stored` donne `segments`, `statements`,
`bytes` et `lost`. Une alerte sur
`increase(pyle_recording_dropped_total[5m]) > 0` et sur
`pyle_recording_unfollowed_total` suffit à ne rien manquer ; voir
[Audit et observabilité](audit.md#métriques).

Une instance tuée (`SIGKILL`, panne de la machine) perd ce qui n'était pas
encore écrit : au plus `flush_secs` de requêtes par session, et
l'enregistrement n'a pas de ligne `end`. Un arrêt normal écrit tout.

## Limites

- **Pas de résultats, pas de valeurs liées.** On sait qu'un `SELECT` a rendu
  12 lignes, pas lesquelles ; qu'un `UPDATE … WHERE id = $1` a touché une
  ligne, pas laquelle.
- **Fail-open.** Une base enregistrée reste utilisable quand l'archive est en
  panne ; les pertes sont comptées, pas empêchées.
- **Le nombre de lignes d'un `COPY` ou d'un portail suspendu** est celui que
  la base annonce ou que `pyled` a compté, pas une copie.
- **Une session qui garde ouvertes plus de 8 Mio de requêtes préparées**
  peut en exécuter une dont `pyled` n'a plus le texte : elle est
  enregistrée `truncated`, texte vide.
- **Pas de recherche.** On relit une session dont on connaît l'identifiant ;
  « qui a touché à telle table » se cherche dans la piste d'audit avec
  `log_queries`, ou dans le bucket avec ses propres outils.
- **Pas de suppression ni de purge par `pyled`.** La rétention est celle du
  verrou ; l'effacement après terme se règle par une règle de cycle de vie
  du bucket.
- **Un client S3 minimal.** `pyled` fait quatre appels signés SigV4
  (`PutObject`, `ListObjectsV2`, `GetObject`,
  `GetObjectLockConfiguration`), sans le SDK AWS : pas de chiffrement SSE-C,
  pas d'envoi en plusieurs parties. Le chiffrement par défaut du bucket
  (SSE-S3, SSE-KMS avec les droits `kms:GenerateDataKey` et `kms:Decrypt`)
  s'applique sans réglage. Vérifié contre MinIO ; à vérifier une fois sur le
  service utilisé.
- **Si deux écritures visent la même clé** (identifiant de session rejoué
  après une restauration), Object Lock garde les deux versions ; la relecture
  montre la dernière.
