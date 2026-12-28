# Politique d'accès

Une règle associe un groupe OIDC à des rôles sur une ou plusieurs bases
logiques. La politique alimente `GET /api/v1/databases` et contrôle les
connexions [PostgreSQL](../reference/proxy.md), [MySQL, Doris et ClickHouse](../connections/multi-engines.md).
Les messages de refus ci-dessous concernent PostgreSQL.

## Autorisation

Refus par défaut. Une connexion passe si une règle de la politique nomme un
groupe de l'utilisateur (comparaison exacte), la base demandée et le rôle
demandé. Sinon, une seule réponse, que la base n'existe pas, que le rôle
n'existe pas ou que la politique refuse :

```text
FATAL 28000: alice is not allowed to connect to database "demo" as role "demo_rw"
HINT:  Roles you may use on "demo": demo_ro.
```

Le `HINT` ne cite que les rôles que cette identité peut prendre sur cette
base ; s'il n'y en a aucun, il renvoie à `pyle db ls` et ne dit rien de la
base. La base cible n'est pas contactée, et l'audit reçoit `pg_access_denied`.
Être admin de pyle n'ouvre aucune base.

Quand le refus vient d'un groupe retiré dans Keycloak depuis la signature du
certificat ([Suivi de Keycloak](../identity/keycloak-sync.md)), le message le dit :
`You are no longer a member of: …`, et renvoie à `pyle login`.

Le port PostgreSQL (`Policy::authorize`) et `GET /api/v1/databases`
(`Policy::accesses`, donc `pyle db ls`) lisent les règles par la même
fonction : ce que la liste montre est ce que la connexion accepte, et un test
le vérifie pour toutes les combinaisons de groupes.

## Rôle par défaut

Un client qui ne nomme pas de rôle envoie un nom d'utilisateur : `psql` celui
du compte local, `pyle` celui du certificat. Quand le `user` du startup est le
nom d'utilisateur de l'identité **et** que la politique ne lui donne qu'un seul
rôle sur la base, c'est ce rôle qui est pris. Avec plusieurs rôles, la
connexion est refusée et le `HINT` les liste : rien n'est deviné.

## Écrire la politique

```yaml
pyle:
  policy:
    file: /etc/pyle/policy.yaml     # optionnel, relu sur SIGHUP
    rules:                           # fixes pour la vie du processus
      - group: db-app-read
        database: demo
        roles: [demo_ro]
```

Le fichier externe place `rules` et `requestable` à la racine. Ses règles
s'ajoutent à celles de la configuration. Dans les deux listes, indiquer
soit `database`, soit `databases` avec une liste non vide et sans doublon.
Chaque base de la liste produit une règle distincte.

`pyled` vérifie les noms dans le catalogue issu de `pyle.databases` et de
`pyle.instances`, après héritage des rôles. Chaque rôle cité doit exister
sur **chaque base** de la règle. Un couple (groupe, base) ne peut apparaître
qu'une fois par liste, fichier externe compris. Une politique invalide
empêche le démarrage. Pour la tester localement, voir la [revue de
politique](policy-review.md).

Une liste `requestable:`, à côté de `rules:`, dit quels rôles un groupe peut
demander pour un temps et qui approuve :
[Accès temporaire sur demande](access-requests.md). Un fichier complet est
fourni dans [`examples/policy.yaml`](https://github.com/Plawn/pgate/blob/master/examples/policy.yaml).

## Rechargement à chaud

```sh
kill -HUP "$(pgrep -x pyled)"
```

relit `pyle.policy.file` et remplace les règles d'un bloc. Un fichier
illisible ou invalide ne change rien : la politique précédente reste en place
et l'audit reçoit `policy_reload_failed` avec la raison (`policy_reloaded` et
le nombre de règles sinon). Les sessions ouvertes ne sont pas touchées : la
politique n'est consultée qu'à la connexion. Le catalogue
(`pyle.databases` et `pyle.instances`) et les règles écrites dans la configuration ne sont lus
qu'au démarrage.

## Côté base cible

`pyled` se connecte sous des rôles partagés. Définir leurs privilèges dans
PostgreSQL, y compris pour les [opérations soumises à approbation](policy-review.md#approuver-une-opération-postgresql).
Exemple pour une lecture seule et une
lecture-écriture (voir aussi `dev/postgres-target/init/01-demo.sql`) :

```sql
CREATE ROLE app_read  LOGIN PASSWORD '…';
CREATE ROLE app_write LOGIN PASSWORD '…';
REVOKE ALL ON DATABASE app FROM PUBLIC;
GRANT CONNECT ON DATABASE app TO app_read, app_write;
GRANT USAGE ON SCHEMA public TO app_read, app_write;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO app_read, app_write;
GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_write;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO app_read, app_write;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT INSERT, UPDATE, DELETE ON TABLES TO app_write;
```

Dans `pg_hba.conf`, n'acceptez ces rôles que depuis l'adresse de `pyled`
(`hostssl app app_read,app_write <ip de pyled>/32 scram-sha-256`) : sans cela
le mot de passe partagé suffit à contourner le proxy.


## Plusieurs bases

Il n'y a qu'un port PostgreSQL, quel que soit le nombre de bases : c'est le
paramètre `database` du message de démarrage qui choisit la cible, parmi les
bases déclarées dans `pyle.databases` ou `pyle.instances`. Cet extrait partage
[une instance](../deploy/databases.md#partager-une-instance) entre deux
bases. Il suppose une [CA bases](../connections/upstream-cert-auth.md) configurée.

```yaml
pyle:
  instances:
    pg_prod:
      host: pg-app.internal
      tls_ca: /etc/pyle/app-ca.crt
      auth: cert
      roles: [app_ro, app_rw]
      databases: [demo, billing]
  policy:
    rules:
      - { group: db-app-read, databases: [demo, billing], roles: [app_ro] }
    requestable:
      - group: db-app-read
        databases: [demo, billing]
        roles: [app_rw]
        approvers: [db-app-leads]
        max_ttl_secs: 3600
```

Un membre de `db-app-read` peut lire les deux bases et demander le rôle
`app_rw` sur chacune pour une heure au maximum. Une approbation sur
`billing` ne donne aucun droit sur `demo`. Le même certificat permet
d'ouvrir plusieurs connexions, chacune autorisée séparément.

```sh
pyle db connect demo --role app_ro
# Un terminal par tunnel
pyle db proxy demo --role app_ro --port 5433
pyle db proxy billing --role app_ro --port 5434
```

Un client qui présente lui-même le certificat (voir
[Se connecter à la main](../reference/proxy.md#se-connecter-à-la-main)) garde le même hôte et le
même port et ne change que `dbname`. Une session reste liée à sa base : comme
avec PostgreSQL en direct, passer de l'une à l'autre ouvre une nouvelle
connexion (`\c billing` dans `psql` refait tout le parcours, autorisation
comprise).

## Limites connues

- `SIGHUP` recharge le fichier de politique. Modifier le catalogue exige
  un redémarrage. La [rotation des secrets](../deploy/secrets.md) est indépendante.
- Le rechargement du fichier laisse les sessions existantes ouvertes.
- Une règle donne un rôle sans limite de durée ; pour un rôle tenu une heure
  et approuvé par quelqu'un, voir [Accès temporaire sur demande](access-requests.md).
- Les groupes sont ceux du certificat : sans le suivi de Keycloak
  ([Suivi de Keycloak](../identity/keycloak-sync.md)), un retrait dans Keycloak prend
  effet au prochain certificat (8 h au plus).
