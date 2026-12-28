# Sorties JSON de `pyle`

Pour un script ou un agent : `--json`, option globale, fait écrire à une
commande **un seul document JSON** sur stdout, et ses erreurs en JSON sur
stderr. Le code de sortie dit le genre d'échec ([CLI `pyle`](cli.md#codes-de-sortie)).

```sh
pyle --json db query demo 'select id, name from widgets' | jq '.rows[]'
pyle db ls --json
```

## Diagnostic

`doctor --json` et `support-bundle` produisent un rapport avec `version`,
`cli_version`, `os`, `architecture`, `ok` et `checks`. Chaque élément de
`checks` comporte `name`, `status` et éventuellement `hint`.
`doctor --json` conserve le rapport sur stdout si un contrôle échoue.
Avec `support-bundle --output FICHIER --json`, stdout contient `version`,
`written` et `ok`. Le rapport complet se trouve dans le fichier.

## Le contrat

- Chaque document commence par `"version": 1`. La version ne monte que si un
  champ change de sens ou disparaît ; un champ **ajouté** ne la change pas :
  un lecteur ignore ce qu'il ne connaît pas.
- Les champs comme `step_up` et `temporary` conservent `null` ou `[]` en
  l'absence de valeur. D'autres, comme `device` dans `status`, sont facultatifs. Les noms sont ceux de l'API de contrôle
  ([API de contrôle](../reference/api.md)).
- Les dates de l'API sont en secondes Unix (`expires_at`, `started_at`…),
  celles de la piste d'audit en millisecondes (`at_ms`).
- Sans `--json`, la sortie est faite pour être lue par une personne et peut
  changer d'une version à l'autre.

Commandes décrites ici : `status`, `db ls`, `db query`, `db schema`,
`request ls`, `request create`, `admin locks`, `admin sessions`,
`admin requests`, `admin audit`. `admin replay --json` garde son format
propre, une ligne JSON par ligne d'enregistrement
([Enregistrement des sessions](../observability/session-recording.md#relire)).

## Les erreurs

Sur stderr, stdout restant vide :

```json
{"version":1,"error":{"code":"denied","message":"…","hint":"…"}}
```

| `code` | Sortie | Quand |
|---|---|---|
| `error` | 1 | tout le reste |
| `query_failed` | 1 | l'instruction de `db query` a échoué dans PostgreSQL |
| `usage` | 2 | ligne de commande refusée (y compris par clap) |
| `not_logged_in` | 3 | aucun login, ou session SSO terminée |
| `certificate_expired` | 3 | le certificat du profil a expiré |
| `denied` | 4 | refus de la politique (base, rôle, action) |
| `locked` | 5 | identité verrouillée par un administrateur |
| `step_up_required` | 6 | la base demande un login plus fort ou plus récent |
| `unreachable` | 7 | `pyled`, Keycloak ou la base hors d'atteinte |

`hint` vaut `null` quand il n'y a pas d'indice. Une erreur venue de
PostgreSQL ajoute `"sqlstate"` (`"42P01"`, `"25006"`…) et, s'il y en a un,
`"detail"`.

`pyle status --json` sur un certificat expiré écrit **les deux** : le
document sur stdout, puis l'erreur `certificate_expired` sur stderr, sortie 3.

## `pyle status`

```json
{"version":1,
 "profile":{"name":"pyle.example.com","source":{"type":"profile"}},
 "server":"https://pyle.example.com","user":"alice","sub":"…",
 "groups":["db-app-read"],"admin":false,
 "certificate":{"serial":"…","not_after":1767225600,"expires_in_secs":28700,"expired":false},
 "other_profiles":["staging"],
 "database":{"name":"demo","source":{"type":"file","path":"/src/app/.pyle.toml"}},
 "role":null,
 "project":{"file":"/src/app/.pyle.toml","used":true,"server":"https://pyle.example.com",
            "databases":[{"alias":"app","database":"demo","role":null,"variable":"DATABASE_URL","default":true}]}}
```

Un `role` choisi a la forme de `database` : `{"name":"demo_ro","source":{…}}`.

`source.type` dit d'où vient le choix : `option`, `variable` (avec `name`),
`file` (avec `path`) ou `profile`. `database`, `role` et `project` sont
`null` quand rien ne les fixe.

## `pyle db ls`

```json
{"version":1,"databases":[
  {"name":"demo","engine":"postgres","protocols":["postgres"],
   "roles":["demo_ro","demo_rw"],
   "temporary":[{"role":"demo_rw","expires_at":1767225600}],
   "requestable":[{"role":"demo_admin","max_ttl_secs":3600}],
   "step_up":{"acr":["2"],"max_auth_age_secs":300}}]}
```

`step_up` est `null` pour une base sans exigence ([Authentification renforcée par base](../access/step-up.md)).

## `pyle db query`

```json
{"version":1,"database":"demo","role":"demo_ro","read_only":true,
 "columns":[{"name":"id","type":"int4"},{"name":"tags","type":"text[]"}],
 "rows":[[1,["a","b"]],[2,null]],
 "row_count":2,"truncated":false,"limit":500,"rows_affected":null}
```

- `type` est le nom PostgreSQL du type, `[]` pour un tableau.
- `truncated` : il y avait plus de lignes que `limit` ; seules les `limit`
  premières sont là (`row_count`).
- `rows_affected` : pour une instruction sans résultat (`UPDATE` sans
  `RETURNING`, `DELETE`…), le nombre de lignes touchées ; `columns` et
  `rows` sont alors vides. `null` pour une requête qui rend des lignes.
- `read_only` : `false` seulement avec `--write`.

Les valeurs, par type :

| Type PostgreSQL | Valeur JSON |
|---|---|
| `bool` | booléen |
| `int2`, `int4`, `int8`, `oid`, `xid`, `cid`, `regclass`, `regtype`, `regproc` | nombre entier (un type `reg*` rend son `oid`, pas le nom) |
| `float4`, `float8` | nombre ; `"NaN"`, `"Infinity"`, `"-Infinity"` en chaîne |
| `numeric` | **chaîne** (`"12.50"`) : un nombre JSON perdrait des chiffres |
| `money` | chaîne, deux décimales, **sans symbole monétaire** (`"1234.50"`) |
| `text`, `varchar`, `char`, `name`, `xml`, enum | chaîne |
| `json`, `jsonb` | la valeur JSON elle-même |
| `uuid`, `inet`, `cidr` | chaîne |
| `date` | `"2026-12-04"` |
| `timestamp` | `"2026-12-04T10:30:00"` |
| `timestamptz` | `"2026-12-04T09:30:00Z"`, **toujours en UTC**, quel que soit le fuseau de la session |
| `time`, `timetz` | `"10:30:00"`, `"10:30:00+01:00"` |
| `interval` | comme psql : `"1 day 02:00:00"` |
| `bytea` | `"\\x0102ff"` |
| tableau | tableau JSON, imbriqué pour plusieurs dimensions |
| domaine | la valeur de son type de base |

Les types que `pyle` ne décode pas — **intervalles (`int4range`,
`tstzrange`…), types composites (lignes, `record`)**, géométrie, types
d'extensions — arrivent en chaîne si leur forme binaire est du texte lisible,
sinon en `bytea` (`"\\x…"`). Les convertir en texte dans la requête :
`select during::text from bookings`.

## `pyle db schema`

```json
{"version":1,"database":"demo","role":"demo_ro","schemas":[
  {"name":"public","tables":[
    {"name":"orders","kind":"table",
     "columns":[{"name":"id","type":"int8","nullable":false,"default":null},
                {"name":"customer_id","type":"int8","nullable":false,"default":null}],
     "primary_key":["id"],
     "indexes":[{"name":"orders_pkey","unique":true,"primary":true,
                 "definition":"CREATE UNIQUE INDEX orders_pkey ON public.orders USING btree (id)"}],
     "foreign_keys":[{"name":"orders_customer_id_fkey","columns":["customer_id"],
                      "references":{"schema":"public","table":"customers","columns":["id"]}}]}]}]}
```

`kind` : `table`, `partitioned_table`, `view`, `materialized_view` ou
`foreign_table`. `primary_key` est `null` sans clé primaire ; `default` est
l'expression SQL de la valeur par défaut, ou `null`. Les schémas système
(`pg_catalog`, `information_schema`, `pg_toast`, schémas temporaires) sont
omis. Le catalogue montre toutes les tables, y compris celles que le rôle ne
peut pas lire.

## `pyle request ls` et `pyle request create`

`request ls` (comme `admin requests`) : `{"version":1,"requests":[…]}` ;
`request create` : `{"version":1,"request":{…}}`. Une demande :

```json
{"id":"…","sub":"…","username":"alice","database":"demo","role":"demo_rw",
 "groups":["db-app-read"],"reason":"INC-482","ttl_secs":1800,"requested_at":1767225600,
 "status":"approved","decided_by":"bob","decided_at":1767225660,
 "expires_at":1767227460,"note":null}
```

`status` : `pending`, `approved`, `denied` ou `expired`. `decided_by`,
`decided_at`, `expires_at` et `note` (raison d'un refus) sont `null` tant
qu'ils n'ont pas de sens.

## `pyle admin locks` et `pyle admin sessions`

```json
{"version":1,"locks":[{"sub":"…","username":"alice","reason":"…","author":"carol",
                       "created_at":1767225600,"expires_at":null}]}
```

```json
{"version":1,"sessions":[{"id":"…","sub":"…","username":"alice","database":"demo",
  "engine":"postgres","protocol":"postgres","role":"demo_ro",
  "client_addr":"10.0.0.5:51234","application_name":"pyle-cli/query",
  "started_at":1767225600,"expires_at":1767254400,"instance":"pyled-0"}]}
```

`application_name` est ce que le client a déclaré, `null` s'il n'a rien dit :
une déclaration, pas une preuve ([Audit et observabilité](../observability/audit.md)).

## `pyle admin audit`

```json
{"version":1,"persisted":true,"events":[
  {"at_ms":1767225600123,"instance":"pyled-0","event":"pg_session_start","sub":"…",
   "username":"alice","session":"…","database":"demo",
   "detail":{"role":"demo_ro","application_name":"pyle-cli/query"}}]}
```

Les événements vont **du plus ancien au plus récent** (l'inverse de la
table). `persisted` est `false` quand `pyled` ne garde pas la piste en base :
ce sont alors les derniers événements de l'instance qui a répondu. `detail`
dépend de l'événement ([Audit et observabilité](../observability/audit.md#la-piste-daudit)).

**Changement** : `admin audit --json` écrivait auparavant un objet JSON par
ligne (JSON Lines), sans version. Il écrit désormais ce document unique ; un
script qui lisait ligne à ligne passe à `jq '.events[]'`.
