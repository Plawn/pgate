# Claude Code avec pgate

Le plugin **pgate** pour Claude Code s'installe une fois par poste. Ensuite,
dans tout dépôt de l'équipe qui a un [`.pgate.toml`](project-file.md),
Claude sait :

- répondre aux questions sur les données (« combien d'utilisateurs actifs
  en base ? ») avec les outils de [`pgate mcp`](mcp.md), en lecture seule ;
- lancer l'application, ses tests et ses migrations avec
  [`pgate run`](cli-run.md), sans `DATABASE_URL` à écrire nulle part ;
- vous demander ce que vous seul pouvez faire — vous connecter, renforcer un
  login, approuver un accès — au lieu de chercher un mot de passe.

Le plugin vit dans ce dépôt, sous `integrations/claude-code/` :

| Fichier | Rôle |
|---|---|
| `.claude-plugin/plugin.json` | le manifeste du plugin |
| `.mcp.json` | le serveur MCP `pgate mcp`, lancé sur le projet de la session |
| `skills/pgate/SKILL.md` | ce que Claude doit savoir de pgate : quel outil pour quoi, quoi faire à chaque refus, ce qu'il ne fait jamais |
| `CLAUDE.snippet.md` | un bloc à copier dans le `CLAUDE.md` d'un projet produit |

Le dépôt est aussi la *marketplace* du plugin :
`.claude-plugin/marketplace.json` à sa racine.

## 1. Installer pgate et se connecter

```sh
curl -fsSL https://github.com/Plawn/pgate/releases/latest/download/install.sh | sh
pgate login --server https://pgate.example.com
```

Le détail (Windows, version précise, login sans navigateur) est dans le
[guide utilisateur](user-guide.md). Le plugin lance `pgate` tel qu'il est
trouvé dans le `PATH` : il doit y être.

## 2. Décrire les bases du projet

À la racine du dépôt, un `.pgate.toml` versionné ([format](project-file.md)) :

```toml
server = "https://pgate.example.com"
database = "app_staging"
role = "app_rw"
```

Puis, une fois pour vérifier :

```sh
pgate run -- npm run dev      # l'application reçoit DATABASE_URL
```

Supprimez du dépôt tout `.env` qui porterait une `DATABASE_URL` avec un mot
de passe : elle n'a plus de raison d'être.

## 3. Installer le plugin

Dans une session Claude Code (v2.1.275 ou plus) :

```text
/plugin install pgate --marketplace Plawn/pgate
```

Ou depuis le terminal, en deux temps :

```sh
claude plugin marketplace add Plawn/pgate
claude plugin install pgate@pgate
```

`claude plugin list` le montre ensuite activé, et `/mcp` le serveur
`plugin:pgate:pgate`. Les outils s'appellent
`mcp__plugin_pgate_pgate__<outil>` : c'est le nom à donner aux règles de
permission pour laisser passer sans confirmation `query`, `describe_schema`,
`list_databases` et `list_requests`, qui ne changent rien.

Le serveur est lancé avec `--project-dir ${CLAUDE_PROJECT_DIR}` : il lit le
`.pgate.toml` du projet ouvert dans la session, quel que soit le répertoire
où Claude Code le démarre.

- Un dépôt qui déclarait déjà `pgate mcp` dans son propre `.mcp.json`
  ([Agents de code](mcp.md#le-brancher)) n'en a plus besoin avec le plugin : le
  retirer évite deux serveurs identiques.
- Pour essayer le plugin depuis une copie de ce dépôt, sans marketplace :
  `claude --plugin-dir integrations/claude-code`.
- Le manifeste porte une `version` : les postes restent sur celle qu'ils ont
  installée tant qu'elle ne change pas. Elle suit celle de `pgate`.

## 4. Dire au projet comment lancer l'application

Le plugin dit à Claude comment se servir de pgate ; le `CLAUDE.md` du projet
lui dit **quelle** commande lance l'application et ses migrations. Copiez-y
le bloc de [`integrations/claude-code/CLAUDE.snippet.md`](https://github.com/Plawn/pgate/blob/master/integrations/claude-code/CLAUDE.snippet.md)
et complétez-le :

```markdown
## Database (pgate)

- Database: `app_staging` (alias `app`), role `app_rw` for the app.
- Start the app: `pgate run -- npm run dev`.
- Migrations: `pgate run -- npx prisma migrate dev`; ask before running them.
```

## Ce que Claude fait, ce qui reste à vous

| Claude peut | Vous seul pouvez |
|---|---|
| lister vos bases et vos rôles, lire un schéma | `pgate login` : `! pgate login` dans l'invite de Claude Code |
| lire des lignes, compter, vérifier, en `READ ONLY` | `! pgate login --step-up <base>` pour une base qui le demande |
| lancer l'application, les tests, une migration sous `pgate run` | décider d'une écriture : Claude vous donne l'instruction, vous la lancez avec `pgate db query --write` |
| demander un rôle sur demande (`request_access`), avec votre accord et votre raison | approuver la demande : c'est le rôle d'un approbateur ([Accès temporaire sur demande](../access/access-requests.md)) |

Claude n'a jamais de mot de passe, de certificat ni d'URL qui survive à une
commande. Le skill lui interdit d'en chercher un, d'en écrire un dans un
`.env` et de contourner un refus (autre rôle, connexion directe à la base).
Ce qui protège vraiment la base reste la politique de `pgated` et le rôle
PostgreSQL que vous lui donnez : préférez pour l'agent un rôle qui lit.

Le préfixe `!` lance la commande dans la session : le navigateur s'ouvre,
vous vous connectez, et Claude reprend où il en était.

## Ce qui est tracé

Toutes les sessions sont à **votre** nom dans la piste d'audit
([Audit et observabilité](../observability/audit.md)), sous l'`application_name` de ce qui les ouvre :

| Ouverte par | `application_name` |
|---|---|
| les outils MCP | `pgate-mcp/claude-code` |
| `pgate run` | `pgate-cli/run` |
| `pgate db query`, `pgate db schema` | `pgate-cli/query`, `pgate-cli/schema` |

Le filtre `application` de l'API d'audit et de la console retrouve ce qu'un
agent a ouvert (`?application=pgate-mcp/`) ; `pgate admin audit` n'a pas
d'option pour lui. Une base enregistrée
([Enregistrement des sessions](../observability/session-recording.md)) garde ses instructions comme
les vôtres. Les demandes d'accès gardent la raison donnée.

## Démonstration sur le projet d'exemple

`examples/claude-code/` est un projet minimal : un `.pgate.toml` sur la pile
locale, une application Node qui affiche le nombre d'utilisateurs actifs, et
son `CLAUDE.md`. La table `users` est créée dans la base `demo` par
`dev/postgres-target/init/02-users.sql` : cinq utilisateurs, trois actifs.

Prérequis : la pile du [démarrage rapide](../deploy/quickstart.md) (Docker, `pgated`
sur `localhost:8080`), Node.js, et `pgate` dans le `PATH`
(`cargo install --path crates/pgate-cli`).

```sh
./dev/gen-certs.sh && docker compose up -d
# une base demo créée avant la table users : la recréer
docker compose up -d --force-recreate --renew-anon-volumes postgres-target
# pgated : étape 2 du démarrage rapide, ou docker compose --profile demo up -d

cp -r examples/claude-code ~/pgate-demo && cd ~/pgate-demo
git init -q && npm install
pgate login             # alice / alice : groupe db-app-read, rôle demo_ro
claude
```

Le projet est copié hors de ce dépôt pour être un dépôt à lui : la recherche
du `.pgate.toml` s'arrête au premier `.git`.

Dans la session, avec le plugin installé :

```text
> combien d'utilisateurs actifs en base ?
  ● pgate - describe_schema (MCP)(table: "users")
  ● pgate - query (MCP)(sql: "select count(*) from users where active")
  Il y a 3 utilisateurs actifs (sur 5) dans la table users de la base demo.

> lance l'application
  ● Bash(pgate run -- npm start)   — en arrière-plan
    pgate: demo as demo_ro in DATABASE_URL
    listening on http://127.0.0.1:3000/
  ● Bash(curl -s http://127.0.0.1:3000/)
    {"active_users":3}
```

Pour voir les refus : `pgate logout`, puis reposer la question — Claude
demande `! pgate login` et s'arrête là. Une instruction d'écriture
(« désactive ada ») est refusée par la transaction en lecture seule, et
Claude vous donne l'instruction plutôt que de chercher un autre chemin.

Ensuite, dans la console filtrée sur l'application `pgate-mcp/` (ou
`GET /api/v1/admin/audit?application=pgate-mcp/`), les sessions de Claude
apparaissent au nom d'alice, sous `pgate-mcp/claude-code`.
