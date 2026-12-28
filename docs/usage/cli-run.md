# `pyle run` — lancer une commande avec ses bases

```console
$ pyle run -- npm run dev                 # les bases du .pyle.toml
$ pyle run app -- cargo sqlx migrate run  # une base, par son nom ou son alias
$ pyle run main analytics -- ./rapport.sh # deux bases du projet
$ pyle run app --role app_ro -- pg_dump --schema-only
```

`pyle run` ouvre un tunnel local vers chaque base, lance la commande avec
l'URL de chacune dans son environnement, et ferme les tunnels quand la
commande se termine. Chaque URL contient un mot de passe aléatoire propre
au tunnel. Éviter de journaliser ces URL et les variables d'environnement.
La clé mTLS et les jetons OIDC restent chez pyle.

```console
$ pyle run -- npm run dev
pyle: main as app_rw in DATABASE_URL
pyle: analytics as analyst in ANALYTICS_DATABASE_URL
pyle: new connections are accepted for 7h 42m, the time your login lasts
```

## Quelles bases

Tout ce qui précède `--` nomme des bases : des alias du
[`.pyle.toml`](project-file.md), ou des noms de base (y compris une base que
le fichier ne déclare pas). Sans base nommée :

1. celle de `PYLE_DATABASE`, si la variable est définie ;
2. sinon **toutes** les bases du fichier projet ;
3. sinon, refus (code 2) : il n'y a rien à ouvrir.

Le rôle de chaque base est celui du fichier projet ; sans lui, `pyled`
prend votre seul rôle sur la base. `--role <rôle>` (sinon `PYLE_ROLE`) ne va
qu'avec une seule base.

## Ce que la commande reçoit

| Variable | Valeur |
|---|---|
| `DATABASE_URL` | l'URL de la base par défaut, ou de la seule base |
| `<ALIAS>_DATABASE_URL`, ou le `env` du fichier projet | l'URL de chaque autre base |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER`, `PGSSLMODE` | la base par défaut, pour `psql`, `pg_dump` et tout client libpq |

Exemple masqué avec `postgresql://app_rw:***@127.0.0.1:50731/app?sslmode=disable`.
Pour la base par défaut, le client reçoit aussi `PGPASSWORD`, `MYSQL_PWD`
ou `CLICKHOUSE_PASSWORD` selon le moteur. Seule la liaison locale est en clair.

La base par défaut est celle que le fichier projet marque `default = true`
si elle fait partie des bases ouvertes, sinon la première nommée. Une base
nommée seule reçoit `DATABASE_URL`, sauf une base du fichier projet qui
n'est pas celle par défaut : elle garde sa variable
(`ANALYTICS_DATABASE_URL`, ou son `env`), et `--env-name DATABASE_URL` la
change pour une exécution.

Pour une exécution, sans toucher au fichier :

- `--env <base>=<VARIABLE>` (répétable) donne la variable d'une base :
  `pyle run main analytics --env analytics=WAREHOUSE_URL -- …` ;
- `--env-name <VARIABLE>`, avec une seule base : `pyle run app --env-name
  POSTGRES_URL -- …`.

Un nom qui commence par `PG` est refusé : ces variables sont lues par libpq.
Deux bases dans la même variable, ou `--env` avec `--env-name` : refus,
code 2.

pyle retire les anciens mots de passe et paramètres de certificats de
PostgreSQL, MySQL et ClickHouse avant de définir les variables des tunnels.
Il retire aussi les paramètres libpq de service, d'adresse et de négociation
TLS qui pourraient détourner ou bloquer la connexion.

## Avec Prisma, Drizzle, sqlx…

Ces outils lisent `DATABASE_URL` : il suffit de les lancer sous `pyle run`.

```console
$ pyle run -- npx prisma migrate dev
$ pyle run -- npx drizzle-kit push
$ pyle run -- cargo sqlx prepare
$ pyle run -- cargo run
$ pyle run -- python manage.py migrate
```

Dans `package.json`, pour que toute l'équipe lance la même chose :

```json
{ "scripts": { "dev": "pyle run -- next dev", "migrate": "pyle run -- prisma migrate dev" } }
```

Un fichier `.env` qui définit aussi `DATABASE_URL` peut rester : la plupart
des chargeurs (`dotenv`, Prisma, `sqlx`) ne remplacent pas une variable déjà
présente dans l'environnement. Si l'outil lit un autre nom, `--env-name`.

Un client réglé sur `sslmode=require` échoue : le tunnel ne propose pas TLS.
Garder le `sslmode=disable` de l'URL.

## Vérifié avant de lancer

La commande n'est jamais lancée avec la moitié de ses bases. Avant de
l'exécuter, `pyle` vérifie, dans l'ordre :

1. la ligne de commande et le fichier projet (code 2) ;
2. le login et le certificat (code 3 : `pyle login`) ;
3. que chaque base et chaque rôle vous sont ouverts, en une seule réponse de
   l'API de contrôle.

Une base fermée arrête tout, avec ce qu'il faut exécuter :

```console
$ pyle run main vault -- ./rapport.sh
pyle: nothing was started: database `vault` asks for the authentication level (acr) 2; yours is 1: run `pyle login --step-up vault`
$ echo $?
6
```

| Code | Cas |
|---|---|
| 4 | base ou rôle hors de vos droits ; un rôle donné sur demande indique le `pyle request create …` à lancer |
| 6 | la base demande un login plus fort : `pyle login --step-up <base>` |

Avec plusieurs bases fermées, chacune a sa ligne et le code est celui de la
première. Si l'API de contrôle ne répond pas, un avertissement est écrit et
la commande démarre : `pyled` répond alors à chaque connexion.

## Pendant que la commande tourne

- Les tunnels écoutent sur `127.0.0.1`, sur des ports que le système
  choisit, et durent autant que la commande. Comme pour
  [`pyle db proxy`](cli.md#pyle-db-proxy--dbeaver-datagrip-applications),
  il faut le mot de passe du tunnel pour s’y connecter.
- Chaque connexion est une session pyle ordinaire, à votre nom, annoncée
  `pyle-cli/run` (`application_name`, dans `pyle admin sessions` et
  l'audit).
- De nouvelles connexions ne sont acceptées que tant que le login dure, ce
  que `pyle` annonce au démarrage. Le certificat est relu à chaque
  connexion : un `pyle login` dans un autre terminal suffit, sans relancer
  la commande.
- `SIGTERM` et `SIGHUP` sont transmis à la commande ; `Ctrl-C` est laissé au
  terminal, qui l'envoie aux deux.

## Code de sortie

Celui de la commande. Si un signal l'a terminée, 128 plus le numéro du signal
(137 pour `SIGKILL`). Une commande introuvable dans le `PATH` : code 1. Les
codes 2 à 7 de [`pyle`](cli.md#codes-de-sortie) ne sortent
qu'avant le lancement : une fois la commande partie, le code est le sien. Un
`Ctrl-C` reçu avant le lancement : 130.

Pour une tâche automatisée, utiliser une [identité de job OIDC](workloads.md)
dédiée. Réserver les profils personnels au poste de l'utilisateur.

## Déléguer un seul rôle PostgreSQL

```sh
pyle run --delegate demo --role demo_ro -- ./analyse
```

Le parent se connecte avec son profil ou une [identité de job](workloads.md).
Le serveur contrôle le droit permanent et exige un rôle marqué `read_only: true` sur la cible. La politique et la restriction sont vérifiées de nouveau
à chaque ouverture. L'administrateur doit limiter les privilèges du rôle
dans PostgreSQL. Le marquage seul ne bloque aucune instruction SQL.

Le processus reçoit l'accès au tunnel local. Le certificat dédié reste en
mémoire, sans privilège administrateur, et expire après cinq minutes au plus
ou à l'expiration du jeton parent si elle est plus proche. Un verrou sur le
parent coupe les connexions dérivées. La déconnexion locale ne constitue
pas une révocation distante. Le numéro de série signé identifie la délégation
dans `cert_issued` et `pg_session_start`. Un ancien serveur qui ignore la
restriction ne permet pas de lancer la commande.

Une commande exécutée avec le compte système du parent peut aussi avoir
accès à son trousseau, à son profil ou à ses fichiers. Pour un agent non
fiable, isoler ces ressources au niveau du système. Le certificat ne prouve
ni l'identité de l'exécutable ni celle d'un modèle IA.

### Consulter et révoquer une délégation

```sh
pyle --json admin delegations
pyle admin delegations --revoke "$SERIAL" --reason "Fin de la mission"
```

Le registre contient les certificats délégués actifs, leur sujet parent, leur
appareil éventuel, leur base, leur rôle et leur expiration. Les routes
`GET /api/v1/admin/delegations` et `POST /api/v1/admin/delegations/revoke`
exigent un administrateur. La révocation supprime le droit de ce certificat.
Elle n'empêche pas un parent encore autorisé de demander un autre certificat.
Pour cela, verrouiller le parent.

Les nouvelles connexions vérifient le registre avant toute connexion amont.
Les sessions déléguées ouvertes le consultent toutes les deux secondes et
se ferment aussi en cas d'erreur ou de dépassement du délai de lecture
(deux secondes). Une opération déjà transmise peut aboutir. La migration 15
partage le registre entre instances. Sans base d'état le registre est local,
borné à 10 000 entrées et perdu au redémarrage. Les certificats délégués
antérieurs au registre doivent être renouvelés. Drainer les instances de
l'ancienne version avant de s'appuyer sur la révocation individuelle.

Les lignes expirées sont exclues des contrôles et de la liste. Une nouvelle
émission les purge. Les événements `cert_issued`, `pg_session_start`,
`delegation_revoked` et `pg_session_end` se recoupent par numéro de série.
