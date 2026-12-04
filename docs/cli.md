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
| `--step-up <base>` | S'authentifie comme cette base le demande : niveau (`acr`) ou login récent ([`step-up.md`](step-up.md)). Sans effet si le login a déjà ce qu'il faut ; incompatible avec `--force`. |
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
([`project-file.md`](project-file.md)).

## Ce qui est stocké

`~/.pgate` (ou `$PGATE_HOME`), répertoires en `0700` :

| Fichier | Contenu |
|---|---|
| `current` | Nom du profil courant. |
| `profiles/<nom>/key.pem` | Clé privée, `0600`. Régénérée à chaque certificat. |
| `profiles/<nom>/cert.pem` | Certificat client. |
| `profiles/<nom>/ca.pem` | CA des certificats utilisateurs renvoyée par `pgated`. |
| `profiles/<nom>/server-ca.pem` | CA du certificat **serveur** du port PostgreSQL, quand `pgated` en annonce une (`GET /api/v1/proxy`). Absent si le serveur a un certificat de CA publique. |
| `profiles/<nom>/profile.json` | Serveur, realm, identité, série et expiration du certificat, adresse du port PostgreSQL. |
| `profiles/<nom>/refresh_token` | Refresh token, `0600` — seulement sans trousseau. |

Le refresh token va dans le trousseau du système (service `pgate`) quand il
fonctionne, sinon dans le fichier ci-dessus. `PGATE_TOKEN_STORE` force le
choix : `auto` (défaut), `keyring` ou `file`.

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
[`access-requests.md`](access-requests.md).

## Ouvrir une base

Trois façons de donner le certificat du login à un client PostgreSQL.

Dans les trois, la base est facultative dans un projet doté d'un
`.pgate.toml` ([`project-file.md`](project-file.md)) ou quand `PGATE_DATABASE`
est définie ; un alias du fichier projet est accepté à sa place.
`--role <rôle>` (sinon `PGATE_ROLE`, sinon le rôle du fichier projet) choisit
le rôle PostgreSQL ; sans rôle défini, `pgated` prend votre seul rôle sur la
base, et refuse en listant les rôles possibles s'il y en a plusieurs.

### `pgate db connect` — psql

```console
$ pgate db connect demo
psql (17.1)
SSL connection (protocol: TLSv1.3, …)
demo=>
$ pgate db connect demo --role demo_ro -- -c 'select count(*) from orders'
```

Lance `psql` (qui doit être dans le `PATH`) vers `pgated` en
`sslmode=verify-full`, avec le certificat, la clé et la CA serveur du profil.
Ce qui suit `--` est passé tel quel à `psql`. `pgate` laisse sa place à `psql` :
Ctrl-C et le code de sortie sont les siens.

Si la base demande un niveau d'authentification ou un login plus récent que
celui du profil, `db connect` repasse d'abord par Keycloak, comme
`pgate login --step-up <base>` ; seulement dans un terminal interactif
([`step-up.md`](step-up.md#côté-utilisateur)).

### `pgate db env` — tout client libpq

```console
$ pgate db env demo
export PGHOST=pgate.example.com
export PGPORT=6432
export PGDATABASE=demo
export PGUSER=alice
export PGSSLMODE=verify-full
export PGSSLCERT=/home/alice/.pgate/profiles/pgate.example.com/cert.pem
export PGSSLKEY=/home/alice/.pgate/profiles/pgate.example.com/key.pem
export PGSSLROOTCERT=/home/alice/.pgate/profiles/pgate.example.com/server-ca.pem
$ eval "$(pgate db env demo)" && pg_dump --schema-only > schema.sql
```

Pour `pg_dump`, `pgbench`, un script : tout ce qui lit les variables `PG*` se
connecte directement à `pgated`, sans tunnel. Les chemins restent valables
après un `pgate login` (les fichiers sont remplacés sur place). Sans CA
annoncée par le serveur, `PGSSLROOTCERT=system` (libpq 16 ou plus récent).

### `pgate db proxy` — DBeaver, DataGrip, applications

```console
$ pgate db proxy demo --port 5433
Tunnel open on 127.0.0.1:5433: database demo as alice, through pgate.example.com:6432.
Certificate valid for 7h 58m; after a `pgate login` the tunnel uses the new one.

  URL   postgresql://alice@127.0.0.1:5433/demo?sslmode=disable
  JDBC  jdbc:postgresql://127.0.0.1:5433/demo?user=alice&sslmode=disable

No TLS, no password: the tunnel authenticates for you. …
Ctrl-C closes it.
```

Pour les clients qui ne savent pas présenter un certificat client, ou pour ne
rien configurer : le tunnel écoute en clair sur la boucle locale et ouvre, pour
chaque connexion, sa propre connexion mTLS à `pgated` avec le certificat du
profil. Dans DBeaver ou DataGrip : hôte `127.0.0.1`, le port, la base, un nom
d'utilisateur quelconque, pas de mot de passe, SSL désactivé (ou « prefer »).

- **La base et le rôle sont ceux de la ligne de commande**, quoi que demande le
  client : le tunnel réécrit `user` et `database` du message de démarrage. Un
  tunnel par base (ports différents).
- Le certificat est relu à chaque connexion : `pgate login` dans un autre
  terminal le renouvelle sans relancer le tunnel. Une fois expiré, les
  nouvelles connexions reçoivent une erreur PostgreSQL en clair
  (`your pgate certificate has expired: run \`pgate login\``) ; les sessions
  déjà ouvertes continuent.
- L'annulation de requête (Ctrl-C dans psql, « Cancel » d'un IDE, JDBC
  `Statement.cancel()`) traverse le tunnel.
- `--port 0` prend un port libre et l'affiche.
- **Tout programme de la machine peut utiliser le tunnel tant qu'il tourne**,
  sans mot de passe, avec vos droits. Il n'écoute que sur `127.0.0.1` ;
  `--bind <adresse>` hors boucle locale est refusé sans `--allow-remote`, qui
  ouvre la base à quiconque atteint cette adresse — à réserver à un conteneur
  ou à un réseau qui vous appartient.
- Un client configuré en `sslmode=require` échoue : le tunnel ne propose pas
  TLS (le chiffrement est entre le tunnel et `pgated`).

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
- `--json` : colonnes typées et lignes ([`cli-json.md`](cli-json.md#pgate-db-query)).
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

## Administration

`pgate admin lock / unlock / locks / sessions` verrouillent une identité et
ferment des sessions ; réservé au rôle `pgate-admin`. Voir
[`revocation.md`](revocation.md).

`pgate admin requests / approve <id> / deny <id> [--reason …]` répondent aux
demandes d'accès temporaire ; il faut être d'un groupe approbateur, le rôle
`pgate-admin` seul ne fait que les lister (`--all` : celles déjà traitées
aussi). Voir [`access-requests.md`](access-requests.md#qui-répond).

`pgate admin audit` lit la piste d'audit : qui s'est connecté à quoi, sous
quel rôle, quand.

```sh
pgate admin audit --user alice --since 24h
pgate admin audit --session <id> --json
```

Filtres `--user`, `--sub`, `--event`, `--database`, `--session`, `--since`,
`--limit`. `--json` écrit un seul document, et non plus une ligne JSON par
événement ([`cli-json.md`](cli-json.md#pgate-admin-audit)). Voir
[`audit.md`](audit.md).

`pgate admin replay --session <id>` relit ce qu'une session enregistrée a
exécuté, dans l'ordre, avec la durée et le résultat de chaque requête ;
`--json` donne une ligne JSON par ligne d'enregistrement. Voir
[`session-recording.md`](session-recording.md#relire).

## Erreurs courantes

| Message | Cause |
|---|---|
| `cannot reach https://…` | `pgated` ou Keycloak injoignable. |
| `login cancelled` | Login refusé ou annulé dans le navigateur. |
| `login timed out` | Aucun retour du navigateur dans le délai. |
| `… refused to issue a certificate: this identity is locked` | Compte verrouillé par un admin. |
| `your session has expired or was revoked: run \`pgate login\`` | Session Keycloak terminée : `db ls` ne peut plus obtenir de token. |
| `your certificate has expired: run \`pgate login\`` | Certificat expiré (8 h par défaut). `db connect`, `db env` et `db proxy` le vérifient avant toute connexion. |
| `you are logged in, but database … asks for …: the identity provider did not authenticate you as asked` | `--step-up` : Keycloak a connecté sans le niveau demandé ; le realm n'a pas de flux pour lui ([`keycloak.md`](keycloak.md#authentification-renforcée-step-up)). |
| `psql was not found in your PATH` | `db connect` a besoin du client PostgreSQL ; sinon `db proxy` et un autre client. |
| `127.0.0.1:5433 is already in use` | Un autre tunnel ou un PostgreSQL local occupe le port : `--port`. |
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

`db connect` rend celui de `psql`. Avec `--json` (option globale), l'erreur
est un document sur stderr et les commandes qui le permettent écrivent un
document sur stdout : [`cli-json.md`](cli-json.md).
