# `pgate run` — lancer une commande avec ses bases

```console
$ pgate run -- npm run dev                 # les bases du .pgate.toml
$ pgate run app -- cargo sqlx migrate run  # une base, par son nom ou son alias
$ pgate run main analytics -- ./rapport.sh # deux bases du projet
$ pgate run app --role app_ro -- pg_dump --schema-only
```

`pgate run` ouvre un tunnel local vers chaque base, lance la commande avec
l'URL de chacune dans son environnement, et ferme les tunnels quand la
commande se termine. Rien à mettre dans un `.env`, aucun port à choisir, et
**aucun secret dans l'environnement** : ni clé, ni certificat, ni mot de
passe. L'URL mène à un port de `127.0.0.1` qui n'existe que le temps de la
commande.

```console
$ pgate run -- npm run dev
pgate: main as app_rw in DATABASE_URL
pgate: analytics as analyst in ANALYTICS_DATABASE_URL
pgate: new connections are accepted for 7h 42m, the time your login lasts
```

## Quelles bases

Tout ce qui précède `--` nomme des bases : des alias du
[`.pgate.toml`](project-file.md), ou des noms de base (y compris une base que
le fichier ne déclare pas). Sans base nommée :

1. celle de `PGATE_DATABASE`, si la variable est définie ;
2. sinon **toutes** les bases du fichier projet ;
3. sinon, refus (code 2) : il n'y a rien à ouvrir.

Le rôle de chaque base est celui du fichier projet ; sans lui, `pgated`
prend votre seul rôle sur la base. `--role <rôle>` (sinon `PGATE_ROLE`) ne va
qu'avec une seule base.

## Ce que la commande reçoit

| Variable | Valeur |
|---|---|
| `DATABASE_URL` | l'URL de la base par défaut, ou de la seule base |
| `<ALIAS>_DATABASE_URL`, ou le `env` du fichier projet | l'URL de chaque autre base |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGSSLMODE` | la base par défaut, pour `psql`, `pg_dump` et tout client libpq |

Une URL a la forme
`postgresql://app_rw@127.0.0.1:50731/app?sslmode=disable` : pas de mot de
passe, et pas de TLS puisque le chiffrement est entre le tunnel et `pgated`.

La base par défaut est celle que le fichier projet marque `default = true`
si elle fait partie des bases ouvertes, sinon la première nommée. Une base
nommée seule reçoit `DATABASE_URL`, sauf une base du fichier projet qui
n'est pas celle par défaut : elle garde sa variable
(`ANALYTICS_DATABASE_URL`, ou son `env`), et `--env-name DATABASE_URL` la
change pour une exécution.

Pour une exécution, sans toucher au fichier :

- `--env <base>=<VARIABLE>` (répétable) donne la variable d'une base :
  `pgate run main analytics --env analytics=WAREHOUSE_URL -- …` ;
- `--env-name <VARIABLE>`, avec une seule base : `pgate run app --env-name
  POSTGRES_URL -- …`.

Un nom qui commence par `PG` est refusé : ces variables sont lues par libpq.
Deux bases dans la même variable, ou `--env` avec `--env-name` : refus,
code 2.

Le reste de l'environnement est transmis tel quel, sauf les variables libpq
qui enverraient un client ailleurs que dans le tunnel ou lui feraient
demander un mot de passe ou TLS : `PGHOSTADDR`, `PGSERVICE`,
`PGSERVICEFILE`, `PGPASSWORD`, `PGPASSFILE`, `PGSSLCERT`, `PGSSLKEY`,
`PGSSLROOTCERT`, `PGSSLCRL`, `PGSSLCRLDIR`, `PGSSLNEGOTIATION`,
`PGREQUIRESSL`, `PGCHANNELBINDING`, `PGGSSENCMODE` et `PGREQUIREAUTH` sont
retirées.

## Avec Prisma, Drizzle, sqlx…

Ces outils lisent `DATABASE_URL` : il suffit de les lancer sous `pgate run`.

```console
$ pgate run -- npx prisma migrate dev
$ pgate run -- npx drizzle-kit push
$ pgate run -- cargo sqlx prepare
$ pgate run -- cargo run
$ pgate run -- python manage.py migrate
```

Dans `package.json`, pour que toute l'équipe lance la même chose :

```json
{ "scripts": { "dev": "pgate run -- next dev", "migrate": "pgate run -- prisma migrate dev" } }
```

Un fichier `.env` qui définit aussi `DATABASE_URL` peut rester : la plupart
des chargeurs (`dotenv`, Prisma, `sqlx`) ne remplacent pas une variable déjà
présente dans l'environnement. Si l'outil lit un autre nom, `--env-name`.

Un client réglé sur `sslmode=require` échoue : le tunnel ne propose pas TLS.
Garder le `sslmode=disable` de l'URL.

## Vérifié avant de lancer

La commande n'est jamais lancée avec la moitié de ses bases. Avant de
l'exécuter, `pgate` vérifie, dans l'ordre :

1. la ligne de commande et le fichier projet (code 2) ;
2. le login et le certificat (code 3 : `pgate login`) ;
3. que chaque base et chaque rôle vous sont ouverts, en une seule réponse de
   l'API de contrôle.

Une base fermée arrête tout, avec ce qu'il faut exécuter :

```console
$ pgate run main vault -- ./rapport.sh
pgate: nothing was started: database `vault` asks for the authentication level (acr) 2; yours is 1: run `pgate login --step-up vault`
$ echo $?
6
```

| Code | Cas |
|---|---|
| 4 | base ou rôle hors de vos droits ; un rôle donné sur demande indique le `pgate request create …` à lancer |
| 6 | la base demande un login plus fort : `pgate login --step-up <base>` |

Avec plusieurs bases fermées, chacune a sa ligne et le code est celui de la
première. Si l'API de contrôle ne répond pas, un avertissement est écrit et
la commande démarre : `pgated` répond alors à chaque connexion.

## Pendant que la commande tourne

- Les tunnels écoutent sur `127.0.0.1`, sur des ports que le système
  choisit, et durent autant que la commande. Comme pour
  [`pgate db proxy`](cli.md#pgate-db-proxy--dbeaver-datagrip-applications),
  tout processus du poste peut s'y connecter pendant ce temps.
- Chaque connexion est une session pgate ordinaire, à votre nom, annoncée
  `pgate-cli/run` (`application_name`, dans `pgate admin sessions` et
  l'audit).
- De nouvelles connexions ne sont acceptées que tant que le login dure, ce
  que `pgate` annonce au démarrage. Le certificat est relu à chaque
  connexion : un `pgate login` dans un autre terminal suffit, sans relancer
  la commande.
- `SIGTERM` et `SIGHUP` sont transmis à la commande ; `Ctrl-C` est laissé au
  terminal, qui l'envoie aux deux.

## Code de sortie

Celui de la commande. Si un signal l'a terminée, 128 plus le numéro du signal
(137 pour `SIGKILL`). Une commande introuvable dans le `PATH` : code 1. Les
codes 2 à 7 de [`pgate`](cli.md#codes-de-sortie) ne sortent
qu'avant le lancement : une fois la commande partie, le code est le sien. Un
`Ctrl-C` reçu avant le lancement : 130.

`pgate run` donne accès à des **personnes**, sur leur poste. Une application
déployée a son propre compte sur la base.
