# Politique d'accès

Qui peut ouvrir quelle base, sous quel rôle. La politique associe un groupe
Keycloak à des rôles PostgreSQL d'une base ; elle est consultée par le port
PostgreSQL à chaque connexion ([Port PostgreSQL](../reference/proxy.md)) et par
`GET /api/v1/databases` ([API de contrôle](../reference/api.md)).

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

Le fichier a la même forme (une liste `rules:`) ; ses règles s'ajoutent à
celles de la configuration. Au chargement, tout est vérifié et toutes les
erreurs sont rapportées ensemble : base absente de `pyle.databases`, rôle non
déclaré dans `pyle.databases.<base>.roles`, groupe vide, liste de rôles vide,
couple (groupe, base) répété, clé inconnue. `pyled` ne démarre pas sur une politique
invalide.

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
(`pyle.databases`) et les règles écrites dans la configuration ne sont lus
qu'au démarrage.

## Côté base cible

`pyled` se connecte sous des rôles partagés ; ce qu'ils peuvent faire se règle
dans PostgreSQL, pas dans pyle. Exemple pour une lecture seule et une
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
bases déclarées dans `pyle.databases` ou `pyle.instances`. Pour plusieurs bases
logiques sur une même instance physique, utilisez `pyle.instances` (voir
[Configuration de référence](../deploy/configuration.md#pyleinstancesnom--plusieurs-bases-sur-une-même-instance))
et `databases: [...]` dans les règles :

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
      - { group: finance,     database: billing,          roles: [app_rw] }
```

Le certificat de `pyle login` porte l'identité et les groupes, pas une base :
le même sert pour toutes, et l'autorisation est rejouée à chaque connexion,
base par base. Un utilisateur des deux groupes voit les deux bases dans
`pyle db ls` et ouvre autant de sessions qu'il veut, en parallèle :

```sh
pyle db connect demo                 # un psql par base
pyle db proxy demo    --port 5433    # un tunnel par base, ports locaux distincts
pyle db proxy billing --port 5434
```

Un client qui présente lui-même le certificat (voir
[Se connecter à la main](../reference/proxy.md#se-connecter-à-la-main)) garde le même hôte et le
même port et ne change que `dbname`. Une session reste liée à sa base : comme
avec PostgreSQL en direct, passer de l'une à l'autre ouvre une nouvelle
connexion (`\c billing` dans `psql` refait tout le parcours, autorisation
comprise).

## Limites connues

- Seul le fichier de politique se recharge à chaud ; ajouter une base au
  catalogue demande un redémarrage.
- Un changement de politique ne coupe pas les sessions déjà ouvertes.
- Une règle donne un rôle sans limite de durée ; pour un rôle tenu une heure
  et approuvé par quelqu'un, voir [Accès temporaire sur demande](access-requests.md).
- Les groupes sont ceux du certificat : sans le suivi de Keycloak
  ([Suivi de Keycloak](../identity/keycloak-sync.md)), un retrait dans Keycloak prend
  effet au prochain certificat (8 h au plus).
