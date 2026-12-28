# Guide utilisateur

Atteindre une base PostgreSQL à travers pyle, de l'installation à la
première requête. Voir aussi les [autres moteurs](../connections/multi-engines.md)
et la [référence des commandes](../reference/cli.md).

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

Le script vérifie la somme SHA-256 de l'archive et installe `pyle`,
`pyle-agent` et, lorsqu'il est fourni, `pyle-session` dans `~/.local/bin` (Windows : `%LOCALAPPDATA%\pyle\bin`, ajouté
au `PATH`). Relancer la même commande met à jour.

| Variable | |
|---|---|
| `PYLE_VERSION` | une version précise (`v0.3.0`) au lieu de la dernière |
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
pyle 0.3.0
```

Pour `pyle db connect` sur PostgreSQL, il faut aussi `psql` (paquet `postgresql-client`,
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
DATABASE  ROLES       ON REQUEST
app       app_ro      app_rw (1h 00m at most)
metrics   metrics_ro  -
```

Chaque ligne correspond à une base. `ROLES` indique les rôles disponibles
immédiatement. Si une base manque, vérifier le profil actif avec `pyle status`
puis demander à l'administrateur de vérifier les accès.

Une colonne `ON REQUEST` liste les rôles que vous pouvez obtenir pour un
temps, après accord d'un approbateur :

```sh
pyle request create --database app --role app_rw --ttl 1h --reason "pourquoi"
pyle request ls        # où en est la demande
```

Une fois la demande approuvée, le rôle apparaît dans `pyle db ls` avec le temps qui
reste ; à son terme, les sessions ouvertes avec lui sont fermées.

## 4. Ouvrir une base

### Avec `psql`

```sh
pyle db connect metrics             # un seul rôle disponible
pyle db connect app --role app_ro   # un rôle précis s'il y en a plusieurs
pyle db connect app --role app_ro -- -c 'select now()'
```

### Avec DBeaver, DataGrip, pgAdmin

Ouvrir un tunnel, et le laisser tourner :

```console
$ pyle db proxy app --role app_ro --port 5433
Tunnel open on 127.0.0.1:5433: database app as app_ro, through pyle.example.com:6432.
Certificate valid for 7h 58m; after a `pyle login` the tunnel uses the new one.

  URL   postgresql://app_ro@127.0.0.1:5433/app?sslmode=disable
  JDBC  jdbc:postgresql://127.0.0.1:5433/app?user=app_ro&sslmode=disable

Local password: <mot de passe temporaire>
Ctrl-C closes it.
```

Dans DBeaver : *Nouvelle connexion → PostgreSQL*.

| Champ | Valeur |
|---|---|
| Host | `127.0.0.1` |
| Port | `5433` (celui du tunnel) |
| Database | `app` |
| Username | `app_ro` (valeur affichée par le tunnel) |
| Password | la valeur affichée après `Local password:` |
| Onglet SSL | désactivé |

La connexion locale sur `127.0.0.1` est en clair. Le tunnel utilise mTLS
jusqu'à `pyled` et impose la base et le rôle indiqués à son lancement.
Pour changer de rôle ou de base, ouvrir un autre tunnel sur un port libre.
Chaque nouveau tunnel génère son propre mot de passe.

Après `pyle login`, le tunnel utilise le nouveau certificat pour les
prochaines connexions. Les sessions PostgreSQL en cours restent liées
à leur certificat initial.

### Depuis une application ou un script

En local, pendant le développement, `pyle run` lance la commande avec un
tunnel et `DATABASE_URL` (ou la variable que le fichier projet donne à la
base) dans son environnement. L'URL contient le mot de passe temporaire
du tunnel. Éviter de la journaliser.

```sh
pyle run app --role app_ro -- ./mon-application
pyle run -- npx prisma migrate dev     # dans un dépôt doté d'un .pyle.toml
pyle run -- npx drizzle-kit push
pyle run -- cargo sqlx migrate run
```

Le tunnel disparaît avec la commande. Variables, plusieurs bases, codes de
sortie : [`pyle run`](cli-run.md).

Pour les outils PostgreSQL comme `pg_dump`, `pgbench` et `psql`, la commande
reçoit aussi les variables de connexion libpq.

```sh
pyle run app --role app_ro -- pg_dump --schema-only > schema.sql
```

Un [accès direct avec `pyle db env`](cli.md#pyle-db-env--mtls-direct-sur-demande)
exige un profil créé et utilisé avec `PYLE_KEY_STORE=file`. Pour les tâches
automatisées, voir les [identités de jobs OIDC](workloads.md).

### Dans un dépôt

Si un fichier `.pyle.toml` est présent à la racine du dépôt, le serveur, la
base et le rôle y sont déjà renseignés : `pyle login`, `pyle status`,
`pyle db connect`, `pyle db proxy` et `pyle run`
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
| Le client demande un mot de passe | le tunnel authentifie les connexions locales | vérifier l'adresse `127.0.0.1` et le port, puis saisir le `Local password` du tunnel en cours |
| Le client échoue en `sslmode=require` | le tunnel ne parle pas TLS côté poste | SSL désactivé dans le client |

## Bon à savoir

- **Votre certificat est personnel.** Par défaut, la clé privée reste dans
  la Secure Enclave sur macOS ou en mémoire sur les autres systèmes.
  Le [profil](cli.md#ce-qui-est-stocké) conserve le certificat dans `~/.pyle`.
  En cas de perte du poste, prévenir immédiatement un administrateur.
- **Garder le mot de passe du tunnel confidentiel.** Toute application qui
  le connaît et peut joindre le port peut utiliser vos droits. Fermer le
  tunnel avec Ctrl-C après usage.
- Une session PostgreSQL se termine au plus tard à l'expiration de son
  certificat. Pour un traitement long, faire `pyle login` juste avant.
- Les connexions sont journalisées. Selon la configuration de la base,
  le texte des requêtes peut aussi être [journalisé](../observability/audit.md)
  ou [enregistré](../observability/session-recording.md).
- Plusieurs environnements (production, recette) : un `pyle login --server`
  par adresse crée un profil pour chacune ; `--profile <nom>` choisit
  ([CLI `pyle`](cli.md#profils)).
