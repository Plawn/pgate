# `pgate mcp` — vos bases pour un agent de code

```console
$ pgate mcp        # un serveur MCP sur l'entrée et la sortie standard
```

`pgate mcp` donne à un agent de code (Claude Code, ou tout client du
[Model Context Protocol](https://modelcontextprotocol.io)) les bases que
**vous** avez le droit d'ouvrir, **en lecture seule**, sous votre identité.
L'agent ne reçoit ni mot de passe, ni certificat, ni URL : il appelle des
outils, et `pgate` ouvre les sessions avec votre login, comme
`pgate db query`. Chaque session est la vôtre dans l'audit, sous le nom de
l'agent.

Vous vous connectez vous-même, une fois, dans un terminal : `pgate login`.
L'agent ne peut pas le faire à votre place, et le serveur le lui dit.

## Le brancher

Dans Claude Code, pour le dépôt (fichier `.mcp.json` à sa racine, à
versionner : il ne contient aucun secret) :

```json
{
  "mcpServers": {
    "pgate": { "command": "pgate", "args": ["mcp"] }
  }
}
```

ou, pour vous seul : `claude mcp add pgate -- pgate mcp`.

Le serveur est lancé par l'agent dans le dépôt : il y lit le
[`.pgate.toml`](project-file.md), qui donne le serveur `pgated`, les bases du
projet, leurs alias et leurs rôles. Sans fichier projet, il sert le profil
de votre dernier login ; `pgate --profile <nom> mcp` ou `PGATE_PROFILE` en
choisissent un autre.

`--project-dir <répertoire>` fait chercher le fichier projet à partir de ce
répertoire plutôt que du répertoire courant : c'est ce que fait le
[plugin Claude Code](claude-code.md), avec `${CLAUDE_PROJECT_DIR}`, puisque
Claude Code ne dit pas dans quel répertoire il lance le serveur d'un plugin.
Un répertoire absent est une erreur d'usage (code 2).

Le fichier projet et le login sont **relus à chaque appel** : un
`pgate login` fait pendant que l'agent travaille suffit, sans le relancer.

## Les outils

| Outil | Ce qu'il rend |
|---|---|
| `list_databases` | les bases qui vous sont ouvertes, vos rôles, les rôles sur demande et leur durée, les bases qui demandent un login renforcé ; et les bases du fichier projet (`project` : alias, base, rôle, base par défaut) |
| `describe_schema` | tables et vues d'une base : colonnes et types, clé primaire, index, clés étrangères. `table` (`nom` ou `schéma.nom`) pour une seule |
| `query` | les lignes d'**une** instruction SQL, colonnes typées |
| `list_requests` | vos demandes d'accès et leur état |
| `request_access` | demande un rôle pour une durée ; un approbateur doit l'accepter. Rend `{ "request", "next" }` : la demande, et ce qui doit se passer ensuite |

| Outil | Arguments |
|---|---|
| `list_databases`, `list_requests` | aucun |
| `describe_schema` | `database`, `table`, `role` : tous facultatifs |
| `query` | `sql` ; facultatifs : `database`, `role`, `limit` (1 à 1000), `timeout_secs` (1 à 300), ramenés dans ces bornes |
| `request_access` | `database`, `role`, `reason`, `ttl` (`30m`, `2h`) : tous obligatoires |

`database` est un nom de base ou un alias du fichier projet ; sans lui, la
base par défaut du projet. `role` est facultatif : celui du fichier projet,
sinon votre seul rôle sur la base, sinon celui dont le nom dit qu'il lit
(`demo_ro`, `app-read`), comme pour [`pgate db query`](cli.md#interroger-depuis-un-script-ou-un-agent).

Les documents rendus sont ceux de la sortie `--json` de la CLI
([Sorties JSON](cli-json.md)) : `list_databases` rend celui de
`pgate db ls` plus `project`, `query` celui de `pgate db query`,
`describe_schema` celui de `pgate db schema`, `list_requests` celui de
`pgate request ls`.

Seul `request_access` change quelque chose, et rien dans une base : il
enregistre une demande en votre nom ([Accès temporaire sur demande](../access/access-requests.md)).
Les quatre autres sont annoncés en lecture seule (`readOnlyHint`), ce qui
permet à un client de les laisser passer sans confirmation.

## Lecture seule

Chaque instruction de `query` s'exécute dans une transaction `READ ONLY`,
annulée à la fin. Il n'y a **pas** d'équivalent de `--write` : une écriture
est refusée par PostgreSQL (`SQLSTATE 25006`), quel que soit le rôle, et
l'agent s'entend dire de vous donner l'instruction, que vous lancerez avec
`pgate db query --write` si vous la voulez.

| Limite | Par défaut | Au plus |
|---|---|---|
| lignes rendues (`limit`) | 100 | 1000 |
| durée d'une instruction (`timeout_secs`) | 30 s | 300 s |

Une ligne de plus est lue pour savoir s'il en restait : `truncated` le dit.
Une instruction par appel.

La lecture seule est celle de la transaction, pas une analyse du SQL : un
rôle qui a le droit d'appeler une fonction qui écrit hors transaction
(`dblink`, par exemple) le garde. Donnez à l'agent un rôle qui lit — c'est
celui que `pgate` prend de lui-même quand vous en tenez un.

## Ce que l'agent s'entend dire

Un outil qui échoue rend un texte, pas une erreur du protocole : le code de
la CLI ([Sorties JSON](cli-json.md)), le message, le `SQLSTATE` s'il y en a
un, puis `What to do:` — ce que **l'agent** peut faire, qui n'est pas ce que
vous feriez au terminal.

| Refus | Ce qui est dit à l'agent |
|---|---|
| pas de login, ou login expiré (`not_logged_in`, `certificate_expired`) | vous demander de lancer `! pgate login`, puis rappeler l'outil |
| login trop faible ou trop ancien pour la base (`step_up_required`) | vous demander de lancer `! pgate login --step-up <base>` |
| base ou rôle hors de la politique (`denied`), rôle donné sur demande | proposer `request_access`, avec votre accord et votre raison, pour la durée permise |
| `denied`, rien à demander | ne pas réessayer, vous le dire |
| identité verrouillée (`locked`) | rien à tenter : s'arrêter et vous le dire |
| `pgated` injoignable (`unreachable`) | vous le dire ; le même appel peut marcher plus tard |
| écriture (`25006`), délai dépassé (`57014`), plusieurs instructions | ce serveur ne fait que lire ; resserrer la requête ou augmenter `timeout_secs` ; une instruction à la fois |
| autre erreur SQL | le message et l'indication de PostgreSQL |

```text
step_up_required: database `vault` asks for the authentication level (acr) 2; yours is 1
What to do: this database asks the user for a stronger or more recent
authentication, which only they can give. Ask the user to run
`! pgate login --step-up vault`, then call the tool again.
```

Dans Claude Code, `! pgate login` tapé dans l'invite lance la commande dans
la session : le navigateur s'ouvre, et l'agent reprend.

## Sessions et audit

- Une session PostgreSQL par base et par rôle, gardée entre les appels tant
  que votre certificat est valide, fermée quand l'agent s'en va. Le login
  est revérifié à chaque appel : expiré, les sessions ouvertes sont fermées.
- Les sessions passent par le tunnel de `pgate db query` : en mémoire, sans
  port local, rien qu'un autre programme puisse utiliser.
- Elles s'annoncent `pgate-mcp/<client>`, le nom que l'agent donne en
  arrivant (`pgate-mcp/claude-code`) : c'est l'`application_name` de
  `pgate admin sessions` et de l'événement `pg_session_start`. Un client
  qui ne se nomme pas donne `pgate-mcp/unknown` ; le nom est réduit aux
  caractères sûrs et à 53 caractères. Le filtre `application` de l'API
  d'audit et de la console (pas de `pgate admin audit`) retrouve tout ce
  qu'un agent a ouvert ([Audit et observabilité](../observability/audit.md)) : `?application=pgate-mcp/`.
- Une base enregistrée ([Enregistrement des sessions](../observability/session-recording.md))
  garde les instructions de l'agent comme les vôtres.

## Le protocole

JSON-RPC 2.0, un message par ligne, sur l'entrée et la sortie standard ;
rien d'autre n'est écrit sur la sortie standard. Versions du protocole
acceptées : `2025-06-18`, `2025-03-26`, `2024-11-05`. Le serveur ne déclare
que des outils (ni ressources, ni prompts) et s'arrête quand son entrée est
fermée. Un appel sans nom d'outil ou vers un outil inconnu est une erreur
`-32602`, une méthode inconnue `-32601` ; des arguments invalides, dont un
argument que l'outil ne déclare pas, sont un résultat `isError: true`,
comme tout échec d'un outil.
