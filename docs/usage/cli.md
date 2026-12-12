# CLI `pgate`

`pgate` tourne sur le poste de l'utilisateur. Elle ouvre une session SSO,
fabrique une clé privée locale et obtient de `pgated` un certificat de courte
durée pour cette clé.

## Se connecter

```sh
pgate login --server https://pgate.example.com
```

1. La CLI demande à `pgated` où se connecter (`GET /api/v1/auth` : realm
   Keycloak et client public).
2. Elle ouvre le navigateur sur la page de login Keycloak (Authorization Code
   + PKCE S256). Le retour se fait sur `http://127.0.0.1:<port>/callback`, un
   port libre choisi à chaque login ; seule la redirection portant le `state`
   de ce login est acceptée.
3. Elle génère une paire de clés ECDSA P-256 et envoie un CSR à
   `POST /api/v1/certs` avec le token d'accès.
4. Elle vérifie le certificat reçu contre la CA renvoyée, puis l'enregistre.

La clé privée ne quitte jamais le poste. Le token d'accès n'est jamais écrit
sur disque.

| Option | Effet |
|---|---|
| `--server <url>` (`PGATE_SERVER`) | Adresse de `pgated`. Inutile ensuite : le profil la retient. |
| `--no-browser` | Affiche l'URL au lieu d'ouvrir le navigateur (même machine). |
| `--device` | Poste sans navigateur : affiche un code à saisir depuis un autre appareil (Device Authorization Grant). |
| `--force` | Repasse par le SSO même si la session est encore valide. |
| `--step-up <base>` | S'authentifie comme cette base le demande : niveau (`acr`) ou login récent ([Authentification renforcée par base](../access/step-up.md)). Sans effet si le login a déjà ce qu'il faut ; incompatible avec `--force`. |
| `--timeout <s>` | Attente maximale du login navigateur (300 s par défaut). |

Tant que la session SSO est valide, `pgate login` renouvelle le certificat
sans rouvrir le navigateur (refresh token). Quand elle a expiré ou a été
fermée côté Keycloak, le login repasse par le SSO.

## État et déconnexion

```sh
pgate status    # utilisateur, groupes, validité restante du certificat
pgate logout    # révoque le refresh token, supprime clé, certificat et token
```

`pgate status` sort en code 3 si le certificat a expiré ou si aucun login n'a
eu lieu ([codes de sortie](#codes-de-sortie)). `pgate logout` supprime toujours les fichiers locaux, même si
Keycloak est injoignable (un avertissement le signale).

## Diagnostic

```sh
pgate doctor --server https://pgate.example.com
pgate --profile bureau doctor --agent --json
pgate doctor --offline
pgate support-bundle --output diagnostic.json
```

`doctor` contrôle les réglages de stockage, le profil sélectionné et la
validité du certificat public auprès de la CA enregistrée. Sans profil,
le contrôle local du certificat est omis. `--agent` vérifie en plus que
la CLI est autorisée à communiquer avec l’agent. Ce test n’ouvre aucun
tunnel SQL.

La destination des trois requêtes publiques est, dans l’ordre, `--server`,
`PGATE_SERVER` ou le serveur du profil. Les contrôles locaux gardent le
profil sélectionné même si une autre URL est donnée. `/healthz` vérifie
la réponse du processus, `/readyz` distingue Keycloak et la base d’état,
`/api/v1/auth` vérifie la présence de la configuration SSO. Le délai
maximal est de quatre secondes par requête. `--offline` ou l’absence de
destination désactive ces trois requêtes.

Chaque contrôle donne `ok`, `failed` ou `skipped`. Un contrôle omis ne
valide rien. Le code de sortie est 1 si un contrôle échoue, 0 sinon.
Le rapport reste lisible sur la sortie standard en cas d’échec.

`support-bundle` exécute les mêmes contrôles et produit un seul document
JSON. Sans `--output`, il est affiché sur la sortie standard. Avec cette
option, la CLI crée un nouveau fichier, privé sous Unix, et refuse d’écraser
un fichier existant. Le code de sortie indique si le rapport a pu être
produit. Consulter son champ `ok` pour connaître le résultat des contrôles.

Le rapport contient les versions du format et de la CLI, la plateforme,
l’architecture, les noms des contrôles, leurs états et des conseils fixes.
Il exclut les noms de profils, utilisateurs, bases, adresses, journaux,
réponses brutes et données d’authentification. Aucun envoi automatique.
Ces commandes ne renouvellent aucun certificat, ne lisent pas le trousseau
et ne demandent pas de signature au TPM ou à la Secure Enclave.

## Profils

Un profil = un serveur `pgated`. Par défaut il porte le nom de l'hôte
(`pgate.example.com`, `localhost-8080`) ; `--profile <nom>` (`PGATE_PROFILE`)
en choisit un autre. Le dernier login devient le profil courant.

```sh
pgate login --server https://pgate.staging.example.com --profile staging
pgate status --profile staging
```

Dans un dépôt contenant un `.pgate.toml`, le fichier choisit le profil
connecté à son serveur, entre `PGATE_PROFILE` et le profil courant
([Fichier projet `.pgate.toml`](project-file.md)).

## Ce qui est stocké

`~/.pgate` (ou `$PGATE_HOME`), répertoires en `0700` :

| Fichier | Contenu |
|---|---|
| `current` | Nom du profil courant. |
| `profiles/<nom>/profile.json` | Serveur, realm, identité, série et expiration du certificat, adresse du port PostgreSQL et génération active (remplacé atomiquement). |
| `profiles/<nom>/generations/<id>/key.pem` | Clé privée en mode explicite PGATE_KEY_STORE=file uniquement (0600). |
| `profiles/<nom>/generations/<id>/cert.pem` | Certificat client. |
| `profiles/<nom>/generations/<id>/ca.pem` | CA des certificats utilisateurs renvoyée par `pgated`. |
| `profiles/<nom>/generations/<id>/server-ca.pem` | CA du certificat **serveur** du port PostgreSQL, quand `pgated` en annonce une (`GET /api/v1/proxy`). Absent si le serveur a un certificat de CA publique. |
| `profiles/<nom>/generations/<id>/refresh_token` | Refresh token, `0600` — uniquement avec PGATE_TOKEN_STORE=file. |

Le jeton de renouvellement va dans le trousseau du système (service `pgate`).
Si le trousseau est indisponible, la connexion échoue sans écrire le jeton
sur disque. `PGATE_TOKEN_STORE=auto` et `keyring` ont ce même comportement.
Réserver `PGATE_TOKEN_STORE=file` aux environnements de test isolés.

Sur macOS, pgate fait signer les demandes de certificat et les connexions
mTLS par la [Secure Enclave](https://developer.apple.com/documentation/security/protecting-keys-with-the-secure-enclave).
Si elle est indisponible, l'utilisation d'une clé logicielle demande un choix
explicite, `PGATE_KEY_STORE=memory`. C'est le mode par défaut sur les autres
systèmes. La clé reste alors en mémoire dans le processus.

Pour utiliser un TPM sous Linux ou Windows ou pour déléguer une session
à des applications précises, voir [`pgate-agent`](agent.md).

En mode autonome, chaque processus qui ouvre une connexion protégée obtient sa propre clé
et son propre certificat avec le jeton de renouvellement. Il les réutilise
pour la durée du profil et de leur validité. Pour des connexions fréquentes,
garder un tunnel ouvert évite de solliciter à chaque commande le service
[d'émission des certificats](../access/rate-limits.md).

**Migration** — Relancer `pgate login --force` avec le profil souhaité et
sans les deux variables de stockage. Vérifier les modes avec `pgate status`.
Une fois le nouveau profil enregistré, pgate supprime l'ancienne génération.
Les copies antérieures du certificat et de la clé restent utilisables jusqu'à
expiration ou blocage de l'identité.

## Bases accessibles

```console
$ pgate db ls
DATABASE  ROLES
demo      demo_ro, demo_rw
```

La liste est demandée à `pgated` avec un access token frais (obtenu par le
refresh token, sans navigateur) : elle reflète vos groupes Keycloak du moment
et la politique en vigueur, pas le contenu du certificat local. Si une base
ouverte ici refuse la connexion, votre certificat date d'avant un changement
de groupes : `pgate login` en émet un nouveau.

Avec un seul rôle sur une base, inutile de le nommer : le proxy le prend par
défaut.

Un rôle tenu pour un temps porte ce qu'il en reste (`demo_rw (29m left)`),
et une colonne `ON REQUEST` apparaît quand un rôle peut être demandé.

## Demander un rôle pour un temps

```sh
pgate request create --database demo --role demo_rw --ttl 30m --reason "INC-482"
pgate request ls
```

`--ttl` prend `90s`, `30m`, `8h`, `7d` ou un nombre de secondes, dans la
limite que montre `pgate db ls`. `request ls` liste vos demandes et leur
état : `pending`, `approved` avec le temps restant, `denied` avec la raison
de qui a refusé, `expired`. Une fois la demande approuvée, la connexion
passe sans nouveau `pgate login`. Voir
[Accès temporaire sur demande](../access/access-requests.md).

## Ouvrir une base

Par défaut, pgate établit la connexion mTLS et le client utilise un tunnel local authentifié.

Dans les trois, la base est facultative dans un projet doté d'un
`.pgate.toml` ([Fichier projet `.pgate.toml`](project-file.md)) ou quand `PGATE_DATABASE`
est définie ; un alias du fichier projet est accepté à sa place.
`--role <rôle>` (sinon `PGATE_ROLE`, sinon le rôle du fichier projet) choisit
le rôle PostgreSQL ; sans rôle défini, `pgated` prend votre seul rôle sur la
base, et refuse en listant les rôles possibles s'il y en a plusieurs.

### `pgate db connect` — psql

```console
$ pgate db connect demo
psql (17.1)
demo=>
$ pgate db connect demo --role demo_ro -- -c 'select count(*) from orders'
```

`pgate` ouvre un tunnel sur un port libre de `127.0.0.1` puis lance `psql`
avec un mot de passe local temporaire. Il transmet à `psql` les arguments
après `--`. Le tunnel se ferme à la fin de la commande. Doris utilise `mysql`
et ClickHouse ouvre un tunnel HTTP. En mode fichier explicite, `psql` et
`mysql` se connectent directement en mTLS.

Si la base demande un niveau d'authentification ou un login plus récent que
celui du profil, `db connect` repasse d'abord par Keycloak, comme
`pgate login --step-up <base>` ; seulement dans un terminal interactif
([Authentification renforcée par base](../access/step-up.md#côté-utilisateur)).

### `pgate db env` — mTLS direct sur demande

Pour `pg_dump`, utiliser `pgate run demo -- pg_dump --schema-only`.
`db env` expose les chemins des fichiers mTLS à un pilote externe. La clé
devient lisible par les programmes qui ont accès à ces fichiers. Il faut
un profil dédié créé avec `PGATE_KEY_STORE=file` et la même option lors
de l'utilisation. Un profil protégé refuse l'export, même avec cette option.
Après un renouvellement, redemander les chemins de la génération active.

### `pgate db proxy` — DBeaver, DataGrip, applications

```console
$ pgate db proxy demo --port 5433
Tunnel open on 127.0.0.1:5433: database demo as alice, through pgate.example.com:6432.
Certificate valid for 7h 58m; after a `pgate login` the tunnel uses the new one.

  URL   postgresql://alice@127.0.0.1:5433/demo?sslmode=disable
  JDBC  jdbc:postgresql://127.0.0.1:5433/demo?user=alice&sslmode=disable

Local password: <mot de passe temporaire>
Ctrl-C closes it.
```

Dans DBeaver ou DataGrip, saisir l'adresse, le port, la base, l'utilisateur
et le mot de passe affichés, avec SSL désactivé sur la boucle locale.
Le mot de passe aléatoire n'est valable que pour ce tunnel. Pour éviter
une fuite dans un journal, la commande refuse une sortie redirigée sauf avec
`--password-stdout`, réservé à un canal privé. Préférer `pgate run` pour les scripts.

- **La base et le rôle sont ceux de la ligne de commande**, quoi que demande le
  client : le tunnel réécrit `user` et `database` du message de démarrage. Un
  tunnel par base (ports différents ; `--port` vaut 5433 par défaut).
- Le certificat est relu à chaque connexion : `pgate login` dans un autre
  terminal le renouvelle sans relancer le tunnel. Une fois expiré, les
  nouvelles connexions reçoivent une erreur PostgreSQL en clair
  (`your pgate certificate has expired: run \`pgate login\` (the tunnel can
  stay open)`) ; les sessions déjà ouvertes continuent.
- L'annulation de requête (Ctrl-C dans psql, « Cancel » d'un IDE, JDBC
  `Statement.cancel()`) traverse le tunnel.
- `--port 0` prend un port libre et l'affiche.
- Les sessions s'annoncent `pgate-cli/proxy`, suivi du nom que donne le
  client (`pgate-cli/proxy DBeaver`).
- Par défaut, le tunnel écoute sur `127.0.0.1`. Toute application qui connaît
  le mot de passe et peut joindre le port peut utiliser ce tunnel. Hors boucle
  locale, `--bind` exige `--allow-remote`. La liaison locale circule en clair.
- Un client configuré en `sslmode=require` échoue : le tunnel ne propose pas
  TLS (le chiffrement est entre le tunnel et `pgated`).

## Lancer une commande avec ses bases

```console
$ pgate run -- npm run dev            # les bases du .pgate.toml
$ pgate run app -- cargo sqlx migrate run
```

`pgate run [base…] -- <commande>` ouvre un tunnel par base le temps de la
commande et lui donne `DATABASE_URL` ou les variables du fichier projet,
avec un mot de passe temporaire par tunnel. Voir [`pgate run`](cli-run.md).

## Interroger depuis un script ou un agent

```console
$ pgate db query demo 'select id, name from widgets order by id'   # un tableau
$ pgate --json db query 'select count(*) from orders'      # base du contexte
$ pgate db query demo "update orders set paid = true where id = 42" --role demo_rw --write
$ pgate db schema demo            # tables, vues, colonnes, index, clés
$ pgate db schema demo public.orders --json
```

Sans client PostgreSQL : `pgate` ouvre la session elle-même, par le tunnel de
`db proxy` mais **en mémoire, sans port local** (aucun autre programme ne
peut s'en servir), et s'annonce `pgate-cli/query` ou `pgate-cli/schema`
(`application_name`, visible dans `pgate admin sessions` et l'audit).

- **Une instruction par appel**, dans une transaction à elle :
  `READ ONLY` et annulée par défaut, validée avec `--write`.
- `--timeout <durée>` (`30s` par défaut) devient le `statement_timeout`.
- `--limit <n>` (500 par défaut, 1 000 000 au plus) : lignes gardées ; une
  de plus est lue pour savoir s'il y en avait d'autres, ce que la sortie dit
  (`truncated` en JSON). La mémoire reste bornée quelle que soit la requête.
- `--json` : colonnes typées et lignes ([Sorties JSON](cli-json.md#pgate-db-query)).
- `db schema [base] [table]` : avec un seul argument, c'est la base ; une
  table s'écrit `nom` ou `schéma.nom`.
- La base est facultative : sans elle, celle du contexte (`PGATE_DATABASE`,
  puis la base par défaut du `.pgate.toml`), comme `pgate status` l'affiche.
- **Rôle par défaut** : `--role`, `PGATE_ROLE` ou celui du `.pgate.toml` ;
  sinon votre seul rôle sur la base ; sinon le seul dont le nom dit qu'il lit
  (un mot `ro`, `read`, `readonly`, `reader` ou `readers`, séparé par `_`,
  `-` ou `.` : `demo_ro`, `app-read`), un rôle permanent passant avant un
  rôle tenu pour un temps. Plusieurs candidats : refus, code 2, avec la
  liste des rôles. Une erreur de PostgreSQL sort en code 1, avec son SQLSTATE.

Pour un agent de code (Claude Code…), `pgate mcp` sert ces lectures comme
des outils du Model Context Protocol, sans `--write` : [Agents de code](mcp.md).

## Administration

`pgate admin` : verrous, sessions, demandes d'accès, audit et relecture des
sessions, dans [Administration](cli-admin.md).

## Erreurs courantes

| Message | Cause |
|---|---|
| `cannot reach https://…` | `pgated` ou Keycloak injoignable. |
| `login cancelled` | Login refusé ou annulé dans le navigateur. |
| `login timed out` | Aucun retour du navigateur dans le délai. |
| `… refused to issue a certificate: this identity is locked` | Compte verrouillé par un admin. |
| `your session has expired or was revoked: run \`pgate login\`` | Session Keycloak terminée : `db ls` ne peut plus obtenir de token. |
| `your certificate has expired: run \`pgate login\`` | Certificat expiré (8 h par défaut). `db connect`, `db env` et `db proxy` le vérifient avant toute connexion. |
| `you are logged in, but database … asks for …: the identity provider did not authenticate you as asked` | `--step-up` : Keycloak a connecté sans le niveau demandé ; le realm n'a pas de flux pour lui ([Keycloak](../identity/keycloak.md#authentification-renforcée-step-up)). |
| `psql was not found in your PATH` | `db connect` a besoin du client PostgreSQL ; sinon `db proxy` et un autre client. |
| `127.0.0.1:5433 is already in use: pick another port with --port` | Un autre tunnel ou un PostgreSQL local occupe le port : `--port`. |
| `FATAL: cannot reach pgated: …` (dans le client) | Le tunnel n'atteint pas le port PostgreSQL de `pgated`, ou ne peut pas vérifier son certificat ; le détail est aussi dans le terminal du tunnel. Si le certificat du serveur a changé, `pgate login` récupère la nouvelle CA. |
| `FATAL: your access was revoked by an administrator` | Identité verrouillée pendant la session ; la raison suit. |
| `FATAL: your temporary access to this database has expired` | Fin d'un accès obtenu par `pgate request create` : en redemander un. |
| `cannot ask for role …: access requests are disabled: …` | `pgated` tourne sans base d'état : pas d'accès sur demande sur ce déploiement. |
| `cannot …: this needs the pgate administrator role` | `pgate admin` sans le rôle `pgate-admin`. |
| `FATAL: … is not allowed to connect to database …` | Refus de la politique ; l'indice liste vos rôles. |

## Codes de sortie

| Code | Sens |
|---|---|
| 0 | succès |
| 1 | erreur, dont l'échec d'une instruction de `db query` |
| 2 | ligne de commande invalide |
| 3 | pas de login, session SSO terminée ou certificat expiré : `pgate login` |
| 4 | refus de la politique (base, rôle, action d'administration) |
| 5 | identité verrouillée |
| 6 | la base demande un login plus fort : `pgate login --step-up <base>` |
| 7 | `pgated`, Keycloak ou la base injoignable |

`db connect` rend celui de `psql`, `run` celui de la commande lancée. Avec `--json` (option globale), l'erreur
est un document sur stderr et les commandes qui le permettent écrivent un
document sur stdout : [Sorties JSON](cli-json.md).
