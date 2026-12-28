# Authentification renforcée par base

Une base peut demander plus qu'un login valide : un **niveau
d'authentification** (le claim `acr` de Keycloak, par exemple « avec second
facteur »), un **login récent**, ou les deux. Le certificat porte le niveau et
l'heure du login ; `pyled` les compare à ce que la base demande à chaque
connexion, après la politique d'accès.

```console
$ pyle db connect prod
database `prod` asks for the authentication level (acr) 2; yours is 1: logging you in again (the same as `pyle login --step-up prod`).
…le navigateur s'ouvre, Keycloak demande le second facteur…
prod=>
```

## Configurer

```yaml
pyle:
  databases:
    prod:
      host: pg-prod.internal
      tls_ca: /etc/pyle/prod-ca.crt
      require_acr: 2             # ou gold, ou [gold, platinum]
      max_auth_age_secs: 3600    # login d'il y a une heure au plus
```

| Clé | Sens |
|---|---|
| `require_acr` | Le niveau demandé : un nombre, un nom, ou la liste de ceux qui sont acceptés. Absent : aucun niveau demandé ; une liste vide est refusée au démarrage. |
| `max_auth_age_secs` | Âge maximal du login (`auth_time` du token) au moment de la connexion. Absent : pas de limite autre que la durée du certificat. |

Comparaison des niveaux :

- deux niveaux **numériques** se comparent : `require_acr: 2` accepte `2`,
  `3`… C'est la convention de Keycloak, dont les niveaux (*Level of
  Authentication*) sont des entiers croissants ;
- un **nom** (`gold`, une URN) ne s'accepte qu'à l'identique : pour en
  accepter plusieurs, les lister ;
- un certificat **sans niveau** (token sans claim `acr`, certificat émis par
  une version antérieure) ne satisfait aucun `require_acr`, et un certificat
  sans heure de login aucun `max_auth_age_secs`.

`max_auth_age_secs` se mesure depuis le login chez Keycloak, pas depuis
l'émission du certificat : renouveler le certificat avec la session SSO en
cours (`pyle login`) ne rajeunit rien. Une valeur plus grande que la durée
des certificats (`ca.cert_ttl_secs`) ou de la session SSO a quand même un
effet, puisque la session peut précéder le certificat de plusieurs heures.

Le contrôle a lieu **à l'ouverture** de la session. Une session ouverte n'est
pas fermée quand le login vieillit : elle finit avec le certificat, un verrou
ou la fin d'un accès temporaire, comme les autres.

## Côté utilisateur

```sh
pyle login --step-up prod     # s'authentifier comme la base prod le demande
pyle db connect prod          # le fait de lui-même, dans un terminal
```

`pyle login --step-up <base>` demande à `pyled` ce que la base exige
(`GET /api/v1/databases`, champ `step_up`), puis :

- rien d'exigé, ou niveau déjà tenu : le dit et ne touche à rien ;
- sinon, repasse par Keycloak avec `acr_values` (les niveaux acceptés) et,
  si la base veut un login récent, `max_age=0` : Keycloak redemande alors
  l'authentification même si la session SSO est ouverte ;
- vérifie que le nouveau certificat a ce qui est demandé. Si Keycloak a
  connecté l'utilisateur sans le niveau, la commande échoue en le disant
  (`the identity provider did not authenticate you as asked`) : le login est
  fait, les autres bases restent utilisables.

`pyle db connect` fait la même chose avant de lancer `psql`, seulement quand
quelqu'un est au terminal (entrée et sortie d'erreur interactives) et que
`pyled` répond. Dans un script, avec `db env`, `db proxy` ou un client
direct, c'est le refus de `pyled` qui renseigne :

```
FATAL:  database "prod" asks for a stronger authentication than yours
DETAIL:  Level (acr) asked: 2. Yours: 1.
HINT:  Run `pyle login --step-up prod`, then connect again.
```

SQLSTATE `28000`. Pour un login trop ancien : `asks for a more recent
authentication than yours`, `Asked: at most 1h ago. Yours: 3h ago.` Le refus
vient après la politique : qui n'a pas droit à la base reçoit le refus
habituel et n'apprend pas ce qu'elle demande.

`--step-up` ne se combine pas avec `--force`. Avec `--device`, les paramètres
sont transmis, mais un fournisseur d'identité peut les ignorer sur ce flux :
préférer le navigateur.

## Traces

| Où | Quoi |
|---|---|
| Audit `pg_step_up_required` | chaque refus : `reason` (`acr` ou `auth_age`), `username`, `sub`, `database`, `role`, `serial`, `peer`, `required_acr`, `acr`, `max_auth_age_secs`, `auth_age_secs` |
| Audit `cert_issued` | `acr` et `auth_time` du login derrière chaque certificat |
| Métrique | `pyle_pg_connections_refused_total{reason="step_up_required"}` |

```sh
pyle admin audit --event pg_step_up_required --since 24h
```

## Ce que Keycloak doit faire

`pyled` ne fait que lire `acr` et `auth_time` dans le token ; c'est le realm
qui décide de ce qu'un niveau veut dire. La configuration attendue est dans
[Keycloak](../identity/keycloak.md#authentification-renforcée-step-up).

## Mise à jour

Le niveau et l'heure du login voyagent dans l'extension d'identité du
certificat, passée en version 2 ([Certificats et CA](../reference/certificates.md#format-dun-certificat-utilisateur)) :

- un `pyled` de cette version lit les certificats des deux versions ; ceux
  d'avant la mise à jour n'ouvrent pas les bases qui demandent un niveau ou un
  âge, jusqu'au prochain `pyle login` ;
- une CLI ou un `pyled` **plus anciens refusent** un certificat de version 2.
  Mettre à jour toutes les instances de `pyled` avant d'en laisser une
  signer, et les CLI avec elles ; ne poser `require_acr` qu'ensuite.

## Limites

- **Le niveau est celui du login, pas de la connexion.** Un certificat obtenu
  avec le second facteur ouvre la base pendant toute sa validité (ou
  `max_auth_age_secs`), sans nouveau geste.
- **Pas de contrôle en cours de session**, voir plus haut.
- **`pyled` croit le token** : un realm qui annonce `acr: 2` sans second
  facteur ouvre la base. Le flux d'authentification se vérifie côté Keycloak.
- **Les noms de niveau ne s'ordonnent pas** : seul le numérique connaît
  « au moins ».
