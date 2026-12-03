# Dette technique

Ce qui est connu, assumé pour l'instant, et à reprendre un jour. Une entrée
par sujet : ce qui se passe, pourquoi c'est ainsi, ce qu'il faudrait faire.

## Les erreurs de la cible après authentification passent telles quelles

**Constat.** Une fois `pgated` authentifié auprès de la base cible, une
`ErrorResponse` qu'elle renvoie avant la fin de l'ouverture de session est
transmise au client octet pour octet
(`crates/pgate-proxy/src/pg/session/serve/access.rs`, `open_upstream`, cas `UpstreamError::Refused { authenticated: true, .. }`). Son texte vient de
PostgreSQL et peut nommer ce que `pgate` cache par ailleurs : le nom réel de
la base (`dbname` de la configuration, quand il diffère du nom exposé), ou le
rôle tel que la cible le connaît.

**Pourquoi.** Ces erreurs sont celles qui aident l'utilisateur (base
inexistante, trop de connexions, rôle sans droit `CONNECT`) ; les réécrire
toutes ferait perdre le code SQLSTATE et le message que les clients savent
afficher. Les refus d'authentification de la cible, eux, ne passent jamais :
ils sont remplacés par un message de `pgate`.

**À faire.** Garder le SQLSTATE et la sévérité, et remplacer le message par
un texte de `pgate` quand il contient le `dbname` réel ou un nom d'hôte ; ou
ne laisser passer qu'une liste de codes connus.

## La chaîne de publication n'a jamais tourné

**Constat.** `.github/workflows/release.yml`, `install.sh`, `install.ps1` et
la construction de la CLI sous Windows ont été écrits sans qu'un tag ait
encore été poussé : ils n'ont été vérifiés qu'à la lecture (et `install.sh`
par `sh -n`). L'image, elle, a été construite et démarrée en local.

**Pourquoi.** Publier une version est une décision, pas un test.

**À faire.** Au premier tag `v*`, suivre le workflow jusqu'au bout et essayer
les deux scripts d'installation sur un poste vierge ; corriger puis retirer
cette entrée.

## Pas de jeton IAM vers les bases managées

**Constat.** `auth: cert` demande de poser sa CA dans `ssl_ca_file` et
d'écrire `pg_hba.conf` : impossible sur Amazon RDS, Aurora et la plupart des
offres managées, qui restent donc en `auth: scram` avec un mot de passe dans
la configuration de `pgated`
([`docs/upstream-cert-auth.md`](docs/upstream-cert-auth.md)).

**Pourquoi.** Chaque fournisseur a son mécanisme ; aucun n'était nécessaire
aux bases visées.

**À faire.** Une troisième valeur de `auth` par fournisseur (jeton IAM RDS
signé à chaque session, d'abord), sur le modèle de `UpstreamAuth::Certificate`.

## Un rôle PostgreSQL par utilisateur : évalué, pas fait

**Constat.** Vu de la base, toutes les sessions d'un groupe sont le même
rôle partagé ; l'identité réelle n'est que dans la piste d'audit de `pgated`.

**Pourquoi.** Créer des rôles ferait de `pgated` un administrateur de rôles
sur chaque base (comparaison dans `docs/upstream-cert-auth.md`).

**À faire.** Si pgaudit ou des politiques RLS par personne le demandent :
provisionner les rôles hors ligne depuis Keycloak et ajouter la
correspondance identité → rôle à la politique ; `auth: cert` sait déjà signer
`CN=<rôle de la personne>`.
