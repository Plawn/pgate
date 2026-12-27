# Fichier projet `.pyle.toml`

Un fichier `.pyle.toml` versionné à la racine d'un dépôt indique le serveur
`pyled`, les bases et les rôles utilisés par ce projet. À l'intérieur du
dépôt, `pyle db connect`, `pyle db env`, `pyle db proxy`, `pyle db query`,
`pyle db schema`, `pyle run`, `pyle mcp`, `pyle status` et `pyle login`
fonctionnent sans nom de serveur ni de base :

```sh
pyle login
pyle db connect
pyle db proxy --port 5433
```

## Où il est cherché

À chaque commande, `pyle` cherche `.pyle.toml` dans le répertoire courant,
puis remonte les répertoires parents. La recherche s'arrête au premier
répertoire qui contient `.git` (racine d'un dépôt ou d'un *worktree*, qu'il
s'agisse d'un répertoire ou d'un fichier `.git`).

Un `.pyle.toml` placé à côté de `.git` est lu ; un fichier situé au-dessus de
`.git` ne l'est pas. Un dépôt imbriqué dans un autre n'hérite donc pas du
fichier du dépôt parent.

## Format

Le fichier s'écrit sous une forme courte (une seule base) ou une forme longue
(une ou plusieurs bases avec alias).

### Forme courte

Clés : `server`, `database` et `role` (facultatif).

```toml
server = "https://pyle.example.com"
database = "app_staging"
role = "app_ro"
```

La base prend son propre nom comme alias et `DATABASE_URL` comme variable
d'environnement. Si le nom de la base ne respecte pas la syntaxe d'un alias,
utiliser la forme longue.

### Forme longue

Clé `server` en tête, puis une table `[databases.<alias>]` par base avec
`database`, `role` (facultatif), `env` (facultatif) et `default` (booléen,
`false` par défaut).

```toml
server = "https://pyle.example.com"

[databases.main]
database = "app_staging"
role = "app_rw"
default = true

[databases.analytics]
database = "warehouse"
env = "WAREHOUSE_URL"
```

Un exemple complet à copier en `.pyle.toml` est fourni dans
[`examples/pyle.toml`](https://github.com/Plawn/pgate/blob/master/examples/pyle.toml).

### Règles

- `server` est obligatoire : URL `http://` ou `https://` avec un hôte, sans
  identifiants, paramètres de requête ni fragment.
- Les deux formes ne se mélangent pas : soit `database` en tête, soit
  `[databases.<alias>]` (jamais les deux, ni aucun des deux, ni `[databases]`
  vide).
- `role` en tête ne va qu'avec `database` ; en forme longue, chaque base porte
  son propre `role`.
- `default = true` est obligatoire sur exactement une base quand le fichier en
  déclare plusieurs, et facultatif quand il n'y en a qu'une (elle est alors la
  base par défaut).
- Un alias contient uniquement des lettres ASCII, chiffres, `_`, `-` et `.`,
  commence par une lettre ou un chiffre, et fait 63 caractères au plus.
- `env` nomme la variable d'environnement dans laquelle [`pyle run`](cli-run.md)
  passe l'URL de connexion de la base. Par défaut : `DATABASE_URL` pour la
  base par défaut, `<ALIAS>_DATABASE_URL` pour les autres (alias en
  majuscules, `-` et `.` remplacés par `_` ; par exemple `wh-2` donne
  `WH_2_DATABASE_URL`).
- Un nom de variable contient uniquement des lettres ASCII, chiffres et `_`,
  sans commencer par un chiffre. Deux bases ne peuvent pas partager la même
  variable (explicite ou déduite).
- Tout nom de variable commençant par `PG` (majuscules ou minuscules) est
  refusé : `libpq` et `pyle` lisent ces variables.
- Les clés inconnues sont refusées, à la racine comme dans
  `[databases.<alias>]`.

## Nommer une base

L'argument passé à `db connect`, `db env`, `db proxy`, `db query`,
`db schema` ou `run` (ou la valeur de
`PYLE_DATABASE`) est interprété dans cet ordre :

1. Un **alias** déclaré dans `.pyle.toml` : `pyle` utilise la base de cette
   entrée (et son `role` si aucun n'est donné par ailleurs).
2. Un **nom de base** présent dans `.pyle.toml` : `pyle` utilise cette base
   (et son `role` si aucun n'est donné par ailleurs).
3. Sinon, le **nom d'une base** que le fichier ne connaît pas : il est transmis
   tel quel, sans rôle issu du fichier.

Sans argument ni `PYLE_DATABASE`, la commande utilise la base par défaut du
fichier (et son rôle, s'il est renseigné). Hors projet, une base doit être
nommée.

Les alias du fichier sont aussi reconnus par `pyle login --step-up <alias>`
et `pyle request create --database <alias>`.

## Ordre de priorité

Une règle unique s'applique à toutes les commandes :

| Priorité | Profil | Base | Rôle |
|---|---|---|---|
| 1. Ligne de commande | `--profile <nom>` | argument `<base>` | `--role <rôle>` |
| 2. Variable | `PYLE_PROFILE` | `PYLE_DATABASE` | `PYLE_ROLE` |
| 3. Fichier `.pyle.toml` | profil connecté à `server` | base par défaut | `role` de l'entrée |
| 4. Défaut hors fichier | profil du dernier login | *(erreur : base requise)* | *(choisi par `pyled`)* |

Une variable d'environnement vide (`PYLE_ROLE=`) compte comme non définie.

`pyle status` affiche la source de chaque valeur (`option`,
`variable PYLE_…`, `file <chemin>`, `current profile`) et le tableau des
bases du projet, triées par alias, avec `*` devant la base par défaut :

```console
$ pyle status
Profile:      pyle.example.com (file /home/alice/app/.pyle.toml)
Server:       https://pyle.example.com
User:         alice
Subject:      f47ac10b-58cc-4372-a567-0e02b2c3d479
Groups:       devs
Admin:        no
Certificate:  valid for 7h 59m (until 2026-04-12 18:00 UTC, serial 1a2b3c4d)
Database:     app_staging (file /home/alice/app/.pyle.toml)
Role:         app_rw (file /home/alice/app/.pyle.toml)
Project file: /home/alice/app/.pyle.toml
  ALIAS      DATABASE     ROLE    VARIABLE
  analytics  warehouse    -       WAREHOUSE_URL
* main       app_staging  app_rw  DATABASE_URL
```

Si `PYLE_DATABASE=analytics` est définie, la ligne devient
`Database:     warehouse (variable PYLE_DATABASE)`.

## Profils

Un `.pyle.toml` nomme un `server`, jamais un profil : les noms de profils
appartiennent au poste de chaque utilisateur.

`pyle` sélectionne le profil déjà connecté à ce serveur : le profil courant
s'il correspond à ce serveur, sinon le premier profil par ordre alphabétique.

Si `--profile` ou `PYLE_PROFILE` désigne un profil connecté à un **autre**
serveur, ce profil l'emporte et les bases de `.pyle.toml` ne sont pas
utilisées : elles appartiennent à un autre serveur. `pyle status` l'indique :

```text
Project file: /home/alice/app/.pyle.toml (not used: it is for https://pyle.example.com, another server than this profile's)
```

Dans ce cas, `db connect`, `db env`, `db proxy`, `db query` et `db schema`
exigent un nom de base. Si
le profil demandé pointe vers le même serveur que `.pyle.toml`, le fichier
reste utilisé.

## Sécurité

Un dépôt cloné peut écrire n'importe quelle URL dans `server`. Ouvrir
automatiquement une page de connexion indiquée par un dépôt inconnu exposerait
au hameçonnage.

Seul `pyle login` accepte d'aller vers un serveur auquel aucun profil n'est
encore connecté, après confirmation explicite au terminal (`[y/N]`) :

```console
$ pyle login
/home/alice/app/.pyle.toml asks for the pyle server https://pyle.example.com, where you have never logged in.
Logging in opens the login page that server names. Continue? [y/N]
```

Sans réponse `y` ou `yes`, rien n'est envoyé :

```text
pyle: not logged in: https://pyle.example.com was not contacted. `pyle login --server https://pyle.example.com` logs in without asking
```

Hors terminal interactif (script, redirection, CI), `pyle login` refuse sans
contacter le serveur et affiche la commande à exécuter :

```text
pyle: /home/alice/app/.pyle.toml asks for the pyle server https://pyle.example.com, where you have never logged in: if you trust it, run `pyle login --server https://pyle.example.com`
```

Toutes les autres commandes (`status`, `db ls`, `db connect`, `db env`,
`db proxy`, `db query`, `db schema`, `run`, `request`, `admin`, `logout`)
échouent sans rien contacter et sans
se rabattre sur un autre profil :

```text
pyle: not logged in to https://pyle.example.com, the server of /home/alice/app/.pyle.toml: run `pyle login`
```

Une fois un profil connecté à ce serveur, `pyle login` dans le dépôt
renouvelle le certificat sans redemander confirmation.

## Erreurs

Un `.pyle.toml` illisible ou invalide arrête toute commande lancée depuis ce
répertoire, y compris `pyle status` et `pyle login`. Le message d'erreur
commence toujours par le chemin du fichier :

```text
pyle: /home/alice/app/.pyle.toml: no database: set `database`, or a `[databases.<alias>]` table
```
