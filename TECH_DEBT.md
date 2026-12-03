# Dette technique

Ce qui est connu, assumé pour l'instant, et à reprendre un jour. Une entrée
par sujet : ce qui se passe, pourquoi c'est ainsi, ce qu'il faudrait faire.

## Les erreurs de la cible après authentification passent telles quelles

**Constat.** Une fois `pgated` authentifié auprès de la base cible, une
`ErrorResponse` qu'elle renvoie avant la fin de l'ouverture de session est
transmise au client octet pour octet
(`crates/pgate-proxy/src/pg/session/serve.rs`, `open_upstream`, cas `UpstreamError::Refused { authenticated: true, .. }`). Son texte vient de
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

## La CI et la suite end to end n'ont jamais tourné sur le dépôt

**Constat.** `.github/workflows/ci.yml` (fmt, clippy, tests, job `e2e`) n'a
pas encore été exécuté : les vérifications ont toutes été faites sur un poste
(macOS). `tests/e2e/run.sh` y passe, sauf pour pgjdbc.

**Pourquoi.** Le dépôt n'avait pas été poussé au moment où la suite a été
écrite.

**À faire.** Au premier push, suivre le passage complet et corriger ce qui
ne tient que sur un poste (chemins, `host.docker.internal` sous Linux, temps
de démarrage de Keycloak).

## pgjdbc n'a jamais été passé

**Constat.** Le client pgjdbc de `tests/e2e/clients/` n'a été lancé ni en
local ni en CI. DBeaver, DataGrip et les applications JVM ne sont donc
vérifiés qu'indirectement, et le critère « client JDBC » reste sur parole
([`docs/compatibility.md`](docs/compatibility.md)).

**Pourquoi.** L'image et le pilote n'ont pas pu être téléchargés (réseau trop
lent le jour de l'écriture).

**À faire.** `E2E_CLIENTS=pgjdbc tests/e2e/run.sh`, en direct et à travers le
tunnel ; mettre à jour la ligne pgjdbc et la première limitation de
`docs/compatibility.md`.

## Des fichiers dépassent la limite de taille de `CLAUDE.md`

**Constat.** Écrits avant la règle (300 lignes visées, 400 au plus) :
`crates/pgate-proxy/tests/pg_relay.rs` (~750), `src/store.rs` (~580),
`tests/postgres.rs` (~530), `src/config.rs` (~490), `tests/e2e/run.sh`
(~480).

**Pourquoi.** La règle demande de les découper avant de les étendre, pas de
les reprendre tous d'un coup.

**À faire.** À la prochaine modification de chacun : un commit qui déplace
sans modifier (module répertoire, un fichier par thème de test, `lib.sh`
pour le script), puis la modification.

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
