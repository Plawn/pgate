# Authentification vers la base par certificat

Par défaut `pgated` se connecte à une base cible avec le mot de passe SCRAM
de chaque rôle partagé, écrit dans sa configuration. Avec `auth: cert` il n'y
a plus de mot de passe de base nulle part : à chaque session, `pgated` se
signe un certificat client au nom du rôle, valable quelques minutes, et
PostgreSQL l'accepte par la méthode `cert` de `pg_hba.conf`.

```
client ── mTLS, certificat utilisateur (CA utilisateurs) ──► pgated
pgated ── TLS, certificat CN=<rôle> (CA bases), 5 min ─────► PostgreSQL
```

Ce que ça change : rien à faire tourner côté base quand quelqu'un part, pas
de secret de base à distribuer aux instances, et un secret volé dans la
configuration ne suffit plus — il faut la clé de la CA bases.

## Deux CA, jamais la même

| CA | signe | à qui PostgreSQL / `pgated` fait confiance |
|---|---|---|
| CA utilisateurs (`pgate.ca`) | les certificats de `pgate login` | `pgated`, sur son port PostgreSQL |
| CA bases (`pgate.database_ca`) | les certificats que `pgated` présente aux bases | chaque PostgreSQL, par `ssl_ca_file` |

Si c'était la même, tout certificat utilisateur dont le nom commun tombe sur
un rôle serait un accès direct à la base, sans passer par `pgated`. `pgated`
refuse de démarrer quand `pgate.database_ca.cert` est le certificat de
`pgate.ca.cert`.

Le certificat d'une session porte : nom commun = le rôle, usage
`clientAuth`, une clé P-256 générée pour lui et jamais écrite, une validité
de `cert_ttl_secs` (plus une minute en arrière pour les écarts d'horloge).
Il ne porte pas l'identité de l'utilisateur : celle-ci reste dans la piste
d'audit de `pgated` ([`audit.md`](audit.md)), et dans `application_name` si
le client le renseigne.

## Mise en place

### 1. Créer la CA bases

```sh
pgated ca init --cert /etc/pgate/db-ca.crt --key /etc/pgate/db-ca.key \
  --common-name "pgate database CA"
```

La clé va dans un secret monté sur chaque instance de `pgated`, comme celle
de la CA utilisateurs. Une CA par environnement : celle de la recette ne doit
pas ouvrir la production.

### 2. Côté PostgreSQL

`postgresql.conf` — le serveur doit déjà être en TLS :

```
ssl = on
ssl_ca_file = '/etc/postgresql/pgate-db-ca.crt'   # le certificat de l'étape 1
```

`pg_hba.conf` — une ligne `cert` par base, pour les seuls rôles partagés,
depuis les seules adresses de `pgated`, placée **avant** les lignes plus
larges (la première qui correspond gagne) :

```
# TYPE   DATABASE  USER                ADDRESS        METHOD
hostssl  app       app_read,app_write  10.0.3.11/32   cert
hostssl  app       app_read,app_write  10.0.3.12/32   cert
```

Puis `SELECT pg_reload_conf();` (les deux fichiers sont relus à chaud).

À respecter :

- **jamais `all` dans la colonne USER** d'une ligne `cert` : la CA bases
  pourrait alors signer un certificat `postgres`. Lister les rôles partagés,
  ou un groupe (`+pgate_roles`) dont aucun superutilisateur n'est membre ;
- **restreindre par adresse source** aux instances de `pgated` (`/32`), ou au
  sous-réseau qui ne contient qu'elles. Un certificat volé pendant ses cinq
  minutes ne sert alors à rien depuis ailleurs ;
- les rôles n'ont plus besoin de mot de passe : `ALTER ROLE app_read
  PASSWORD NULL;` une fois la bascule faite, pour qu'il ne reste pas un
  second chemin ;
- `cert` exige que le nom commun soit le nom du rôle. Pas de `map=` à
  prévoir : `pgated` émet exactement ce nom.

### 3. Côté `pgated`

```yaml
pgate:
  database_ca:
    cert: /etc/pgate/db-ca.crt
    key: /run/secrets/pgate_db_ca_key
    cert_ttl_secs: 300
  databases:
    app:
      host: pg-app.internal
      tls: verify-full
      tls_ca: /etc/pgate/app-ca.crt
      auth: cert            # scram par défaut
      roles:
        app_read: {}
        app_write: {}
```

| Clé | Défaut | Rôle |
|---|---|---|
| `pgate.database_ca.cert`, `.key` | — | CA bases (PEM). Obligatoires dès qu'une base est en `auth: cert`. |
| `pgate.database_ca.cert_ttl_secs` | 300 | Validité du certificat d'une session. |
| `pgate.databases.<nom>.auth` | `scram` | `scram` (mot de passe par rôle) ou `cert`. |

Le choix se fait base par base : certaines peuvent rester en SCRAM. Une base
est entièrement dans un mode ou dans l'autre. `pgated` refuse de démarrer si
une base en `cert` n'est pas en `tls: verify-full`, si la CA bases manque, ou
si un de ses rôles a encore un `password`.

### 4. Vérifier

```sql
-- depuis une session ouverte à travers pgated
SELECT current_user, client_dn, client_serial
FROM pg_stat_ssl WHERE pid = pg_backend_pid();
```

`client_dn` vaut `/CN=<rôle>` et `client_serial` change à chaque session.

## Quand ça ne marche pas

| ce que dit `pgated` (journal, piste d'audit) | cause |
|---|---|
| `the target asks role … for a password: its pg_hba.conf does not answer this connection with cert` | aucune ligne `cert` ne correspond (rôle, base ou adresse source), une ligne `scram-sha-256` plus large est placée avant |
| erreur TLS à la poignée de main (`unknown ca`, `certificate expired`) | `ssl_ca_file` ne contient pas la CA bases ; horloge de `pgated` ou de la base décalée de plus d'une minute |
| `certificate authentication failed for user …` | le certificat est accepté mais la ligne `cert` vise un autre rôle |

Ce détail reste côté `pgated` : il n'est pas montré au client.

## Rotation de la CA bases

`ssl_ca_file` peut contenir plusieurs certificats. Ajouter la nouvelle CA au
fichier, recharger PostgreSQL, basculer `pgate.database_ca` sur chaque
instance de `pgated` (redémarrage, une instance après l'autre), puis retirer
l'ancienne CA du fichier. Les sessions ouvertes ne sont pas touchées :
PostgreSQL ne regarde le certificat qu'à l'ouverture.

En cas de fuite de la clé : retirer la CA de `ssl_ca_file` et recharger
coupe l'accès tout de suite, y compris celui de `pgated`, jusqu'à la bascule.

## Limites

- **Services managés.** La méthode demande de poser sa propre CA dans
  `ssl_ca_file` et d'écrire `pg_hba.conf`. Les offres qui ne donnent accès ni
  à l'un ni à l'autre (Amazon RDS et Aurora, entre autres) restent en
  `auth: scram`. Leur équivalent sans mot de passe durable est le jeton IAM
  (15 minutes sur RDS) ; `pgated` ne sait pas encore en produire. Cloud SQL
  émet ses propres certificats clients, depuis sa CA à lui, et demande quand
  même un mot de passe. À vérifier pour chaque offre avant de s'engager.
- **Un pooler entre `pgated` et la base** (PgBouncer, RDS Proxy) termine
  TLS : c'est lui qui doit vérifier le certificat, et la base ne le voit pas.
- **Le certificat n'est vérifié qu'à l'ouverture.** Une session vit plus
  longtemps que ses cinq minutes ; c'est `pgated` qui coupe les sessions
  (verrou, groupe quitté, expiration du certificat utilisateur).
- **Pas de liste de révocation** : avec cinq minutes de validité et une clé
  qui ne quitte pas la mémoire de `pgated`, il n'y a rien à révoquer à
  l'unité. Ne pas allonger `cert_ttl_secs` pour « avoir de la marge ».
- **La clé de la CA bases vaut tous les rôles listés** sur toutes les bases
  qui lui font confiance. C'est le secret le plus sensible de `pgated` avec
  la clé de la CA utilisateurs ; d'où la liste de rôles et la restriction
  d'adresse dans `pg_hba.conf`.

## Option évaluée : un rôle PostgreSQL par utilisateur

Avec des certificats, rien n'empêche techniquement d'aller plus loin :
`pgated` créerait à la volée un rôle `u_alice` membre de `app_read`, et se
connecterait avec un certificat `CN=u_alice`.

| | rôles partagés (ce qui est fait) | un rôle par utilisateur |
|---|---|---|
| qui a fait quoi, vu de la base | `application_name`, et la piste d'audit de `pgated` | `current_user`, `pg_stat_activity`, pgaudit, RLS par personne |
| droits que `pgated` détient sur la base | aucun au-delà des rôles accordés | `CREATEROLE` et l'administration des rôles de groupe |
| départ d'un utilisateur | rien à faire sur la base | supprimer le rôle, donc réattribuer ou détruire ses objets (`REASSIGN OWNED`, `DROP OWNED`) sur chaque base |
| objets créés | appartiennent au rôle partagé | appartiennent à la personne : invisibles aux collègues sans `SET ROLE` ou droits par défaut |
| `pg_hba.conf` | liste fixe de rôles | une règle par groupe (`+pgate_users`), plus large |
| plusieurs instances | rien à coordonner | création concurrente du même rôle, nettoyage, dérive entre bases |

Décision : **non retenu pour l'instant.** Le gain — l'identité visible de la
base elle-même — est réel pour qui s'appuie sur pgaudit ou sur des politiques
RLS par personne, mais il fait de `pgated` un administrateur de rôles sur
chaque base, ce que le modèle actuel évite précisément, et il ouvre un
chantier de cycle de vie (propriété des objets, nettoyage) sans rapport avec
le relais. La piste d'audit de `pgated` et le journal des requêtes par base
répondent déjà à « qui a fait quoi ».

Si le besoin se confirme, la voie la moins coûteuse n'est pas de créer des
rôles à la volée mais de les provisionner hors ligne (depuis les groupes
Keycloak, par le même mécanisme que [`keycloak-sync.md`](keycloak-sync.md)),
`pgated` se contentant alors de signer `CN=<rôle de la personne>` : le code
de cette page le permet déjà, il ne manque que la correspondance
identité → rôle dans la politique.
