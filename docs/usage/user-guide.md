# Guide utilisateur

Atteindre une base PostgreSQL à travers pyle, de l'installation à la
première requête. La référence complète de la CLI est dans
[CLI `pyle`](cli.md).

En bref : `pyle login` vous identifie auprès du SSO de l'entreprise et pose
sur votre poste un certificat valable quelques heures. Tant qu'il est
valable, vous ouvrez les bases auxquelles vos groupes donnent droit, sans mot
de passe de base de données.

## 1. Installer

**macOS sur Apple Silicon et Linux**

```sh
curl -fsSL https://github.com/Plawn/pgate/releases/latest/download/install.sh | sh
```

**Windows** (PowerShell) :

```powershell
irm https://github.com/Plawn/pgate/releases/latest/download/install.ps1 | iex
```

Le script télécharge le binaire de votre système, vérifie sa somme SHA-256 et
l'installe dans `~/.local/bin` (Windows : `%LOCALAPPDATA%\pyle\bin`, ajouté
au `PATH`). Relancer la même commande met à jour.

| Variable | |
|---|---|
| `PYLE_VERSION` | une version précise (`v0.1.0`) au lieu de la dernière |
| `PYLE_INSTALL_DIR` | un autre répertoire d'installation |
| `PYLE_REPO` | un autre dépôt GitHub (`propriétaire/nom`), pour un fork |

À la main : télécharger l'archive de votre système depuis la
[page des versions](https://github.com/Plawn/pgate/releases), la comparer à
`SHA256SUMS`, en extraire `pyle`.

| Système | Archive |
|---|---|
| Linux x86_64 / ARM64 | `pyle-<version>-{x86_64,aarch64}-unknown-linux-musl.tar.gz` |
| macOS sur Apple Silicon | `pyle-<version>-aarch64-apple-darwin.tar.gz` |
| Windows x86_64 | `pyle-<version>-x86_64-pc-windows-msvc.zip` |

Sur macOS, le script choisit la version ARM64 même depuis un terminal
sous Rosetta. Les Mac Intel ne sont pas pris en charge.

```console
$ pyle --version
pyle 0.2.0
```

Pour `pyle db connect`, il faut aussi `psql` (paquet `postgresql-client`,
`brew install libpq`). Les autres façons de se connecter n'en ont pas besoin.

## 2. Se connecter

```sh
pyle login --server https://pyle.example.com
```

L'adresse est celle que votre équipe vous a donnée ; elle n'est demandée
qu'une fois. Le navigateur s'ouvre sur la page de connexion de l'entreprise ;
une fois identifié, revenez au terminal :

```console
Logged in to https://pyle.example.com as alice. Certificate valid for 8h 00m.
```

- Sur une machine sans navigateur (serveur, SSH) : `pyle login --device`
  affiche un code à saisir depuis un autre appareil.
- `pyle status` dit qui vous êtes et combien de temps il reste.
- Quand le certificat expire, refaire `pyle login` : tant que votre session
  SSO est ouverte, il se renouvelle sans repasser par le navigateur.
- `pyle logout` efface le certificat du poste.

## 3. Voir ses bases

```console
$ pyle db ls
DATABASE  ROLES
app       app_ro, app_rw
metrics   metrics_ro
```

Chaque ligne est une base que vos groupes vous ouvrent, avec les rôles
PostgreSQL que vous pouvez y prendre. Une base absente de la liste : il vous
manque un groupe, à demander à qui gère les accès.

Une colonne `ON REQUEST` liste les rôles que vous pouvez obtenir pour un
temps, après accord d'un approbateur :

```sh
pyle request create --database app --role app_rw --ttl 1h --reason "pourquoi"
pyle request ls        # où en est la demande
```

Une fois approuvée, le rôle apparaît dans `pyle db ls` avec le temps qui
reste ; à son terme, les sessions ouvertes avec lui sont fermées.

## 4. Ouvrir une base

### Avec `psql`

```sh
pyle db connect app                 # votre seul rôle, ou
pyle db connect app --role app_ro   # un rôle précis s'il y en a plusieurs
pyle db connect app -- -c 'select now()'
```

### Avec DBeaver, DataGrip, pgAdmin

Ouvrir un tunnel, et le laisser tourner :

```console
$ pyle db proxy app --role app_ro --port 5433
Tunnel open on 127.0.0.1:5433: database app as alice, through pyle.example.com:6432.

  URL   postgresql://alice@127.0.0.1:5433/app?sslmode=disable
  JDBC  jdbc:postgresql://127.0.0.1:5433/app?user=alice&sslmode=disable
```

Dans DBeaver : *Nouvelle connexion → PostgreSQL*.

| Champ | Valeur |
|---|---|
| Host | `127.0.0.1` |
| Port | `5433` (celui du tunnel) |
| Database | `app` |
| Username | votre nom (n'importe quelle valeur convient) |
| Password | vide |
| Onglet SSL | désactivé |

Le chiffrement et l'authentification sont faits par le tunnel, entre votre
poste et pyle : il n'y a rien d'autre à régler. La base et le rôle sont ceux
de la commande `pyle db proxy`, quoi qu'indique le client ; pour une autre
base ou un autre rôle, un autre tunnel sur un autre port.

Après un `pyle login`, le tunnel utilise le nouveau certificat sans être
relancé.

### Depuis une application ou un script

En local, pendant le développement, `pyle run` lance la commande avec un
tunnel et `DATABASE_URL` (ou la variable que le fichier projet donne à la
base) dans son environnement, sans `.env` ni secret :

```sh
pyle run app -- ./mon-application
pyle run -- npx prisma migrate dev     # dans un dépôt doté d'un .pyle.toml
pyle run -- npx drizzle-kit push
pyle run -- cargo sqlx migrate run
```

Le tunnel disparaît avec la commande. Variables, plusieurs bases, codes de
sortie : [`pyle run`](cli-run.md).

Pour les outils PostgreSQL (`pg_dump`, `pgbench`, un script `psql`), sans
tunnel :

```sh
eval "$(pyle db env app --role app_ro)"
pg_dump --schema-only > schema.sql
```

pyle donne accès à des **personnes**. Une application déployée ne doit pas
passer par le certificat de quelqu'un : elle a son propre compte sur la base.

### Dans un dépôt

Si un fichier `.pyle.toml` est présent à la racine du dépôt, le serveur, la
base et le rôle y sont déjà renseignés : `pyle login`, `pyle status`,
`pyle db connect`, `pyle db env`, `pyle db proxy` et `pyle run`
fonctionnent alors sans argument. Voir [Fichier projet `.pyle.toml`](project-file.md).

Un agent de code (Claude Code…) lit vos bases par `pyle mcp`, en lecture
seule et sous votre identité : [Agents de code](mcp.md). Avec Claude Code, le
plugin `pyle` lui apprend en plus à lancer l'application par `pyle run` et
à vous demander le login plutôt qu'un mot de passe :
[Claude Code avec pyle](claude-code.md).

## Quand ça ne marche pas

| Ce que vous voyez | Ce que ça veut dire | Quoi faire |
|---|---|---|
| ``your certificate has expired: run `pyle login` `` | le certificat a plus de quelques heures | `pyle login` |
| `FATAL: … is not allowed to connect to database …` | vos groupes n'ouvrent pas cette base ou ce rôle ; l'indice liste ce que vous avez | `--role` avec un rôle de la liste, ou demander le groupe |
| `FATAL: database "…" asks for a stronger authentication than yours` (ou `a more recent authentication`) | cette base demande un second facteur ou un login récent | `pyle login --step-up <base>`, puis se reconnecter ; `pyle db connect` le propose de lui-même |
| `FATAL: this pyle instance is shutting down` | pyle est en cours de mise à jour | se reconnecter : cela fonctionne tout de suite, sans nouveau login |
| `FATAL: your access was revoked by an administrator` / `this identity is locked` | un administrateur a suspendu vos accès ; la raison suit | le contacter |
| `FATAL: your access to this database was withdrawn` | vous avez été sorti du groupe qui ouvrait cette base | demander le groupe, puis `pyle login` |
| `FATAL: pyle cannot check revocations right now` | incident côté pyle | réessayer dans une minute, prévenir l'équipe qui l'exploite |
| `FATAL: pyle could not reach database "…"` | la base elle-même ne répond pas | prévenir l'équipe de la base |
| `cannot reach https://…` | pyle ou le SSO est injoignable (VPN ?) | vérifier le réseau |
| `psql was not found in your PATH` | `db connect` a besoin de `psql` | l'installer, ou utiliser `db proxy` |
| `127.0.0.1:5433 is already in use: pick another port with --port` | un autre tunnel ou un PostgreSQL local | `--port` avec un autre port |
| Le client demande un mot de passe | il n'est pas connecté au tunnel, ou le tunnel est arrêté | vérifier l'hôte `127.0.0.1`, le port, et que `pyle db proxy` tourne |
| Le client échoue en `sslmode=require` | le tunnel ne parle pas TLS côté poste | SSL désactivé dans le client |

## Bon à savoir

- **Votre certificat est personnel.** Il est dans `~/.pyle`, avec sa clé :
  qui copie ce répertoire agit en votre nom jusqu'à son expiration. Poste
  perdu ou volé : prévenir tout de suite un administrateur, qui verrouille
  vos accès en une commande.
- **Tout programme de votre machine peut utiliser un tunnel ouvert**, sans
  mot de passe et avec vos droits. Le fermer (Ctrl-C) quand vous n'en avez
  plus besoin.
- **Une session ne dépasse pas son certificat** : une connexion ouverte est
  fermée à son expiration. Pour un traitement long, faire `pyle login`
  juste avant.
- Vos connexions sont journalisées (qui, quelle base, quel rôle, quand,
  d'où) ; les requêtes elles-mêmes ne le sont pas par pyle.
- Plusieurs environnements (production, recette) : un `pyle login --server`
  par adresse crée un profil pour chacune ; `--profile <nom>` choisit
  ([CLI `pyle`](cli.md#profils)).
