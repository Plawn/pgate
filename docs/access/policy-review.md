# Vérifier une politique avant de l’appliquer

Les commandes `pyle policy` lisent des fichiers locaux. Elles fonctionnent
sans profil, jeton ou serveur. Leur entrée est le fichier de politique SQL
autonome de [la configuration](policy.md), avec `rules` et `requestable`.
La validation finale des noms contre le catalogue des cibles reste au serveur.

```sh
pyle policy who-can examples/policy.yaml app
pyle policy what-can examples/policy.yaml finance
pyle policy test examples/policy.yaml examples/policy-tests.yaml
pyle --json policy diff examples/policy.yaml proposed.yaml
```

Le diff montre les ajouts et retraits par groupe, base et rôle. Un changement
de durée ou d’approbateurs donne un retrait et un ajout. L’ordre des règles
n’a pas d’incidence sur la comparaison. Les tests évaluent les droits
permanents et les demandes possibles sans approbation en cours.

```yaml
- identity: {sub: a, username: alice, groups: [db-app-read]}
  database: app
  role: app_rw
  expect: request
```

Une attente `allow`, `request` ou `deny` incorrecte fait échouer la commande.
Pour examiner son propre accès après authentification, utiliser
`pyle explain app --role app_rw`. Le résultat reprend la liste visible du
profil et les exigences de reconnexion. Une cible inconnue et une cible
invisible donnent toutes deux `not_visible`. Les verrous et les contrôles du
poste sont encore vérifiés à la connexion.

## Mesurer l’impact sur les ouvertures passées

```sh
umask 077
pyle --json admin audit --event pg_session_start > opens.json
pyle --json policy replay proposed.yaml opens.json
pyle --json policy replay proposed.yaml opens.json --groups snapshots.yaml
```

Ce calcul local ne lance aucune requête SQL et ne modifie aucun droit.
Le fichier facultatif associe chaque identifiant de session à **tous**
les groupes détenus à l’ouverture. Ne pas y substituer les groupes actuels.

```yaml
s1: [db-app-read, finance]
s2: [db-app-write]
```

| Résultat | Interprétation |
|---|---|
| `allow` | Un groupe attesté suffit encore pour le rôle effectivement utilisé. |
| `request` ou `deny` | Avec les groupes complets fournis, le rôle exigerait une demande ou serait refusé. |
| `missing_groups` | Le groupe journalisé ne suffit plus. D’autres groupes ont pu autoriser le rôle. |
| `missing_grant_history` | Le journal mentionne une approbation dont le détail manque. |
| `missing_context` ou `inconsistent_groups` | Le contexte manque ou contredit le groupe journalisé. |

La commande traite les ouvertures PostgreSQL présentes dans l’export v1.
Les filtres, la pagination, la rétention et l’absence de stockage central
limitent cet échantillon. `unobserved_roles` énumère les couples base et rôle
permanents absents de l’échantillon, à examiner avec les responsables.
Des usages saisonniers ou d’autres protocoles peuvent justifier leur maintien.
Conserver les exports et les groupes avec les mêmes restrictions que l’audit.

## Revue de déploiement

`pyle --json policy diff --require-review approved.yaml proposed.yaml`
rend le diff sur stdout et échoue dès qu'une ligne apparaît. Cela inclut un
changement d'approbateurs ou une réduction de durée. Une suppression seule
passe. Utiliser une référence protégée, joindre le diff et le rejeu au
changement, puis réserver la mise à jour de la référence à un relecteur.
Rejouer les ouvertures à chaque revue périodique. Une absence dans
l'échantillon ne prouve jamais qu'un droit peut être supprimé.

## Règles SSH

`pyle policy test-ssh examples/ssh-policy.yaml examples/ssh-policy-tests.yaml`
lit les sections `ssh_rules` et `ssh_requestable` seules. Chaque cas indique
l'identité, l'hôte et `expect`. Omettre `login` vérifie le choix implicite.
Les attentes facultatives `forwarding` et `max_ttl_secs` vérifient le droit
de rediriger et la durée maximale demandable. Les destinations et la
disponibilité du circuit d'approbation restent à vérifier sur le serveur.

## Observer une politique en ligne

```yaml
pyle:
  policy:
    observe:
      rules:
        - {group: db-app-read, database: demo, roles: [demo_ro]}
      requestable: []
```

Le bloc facultatif décrit la politique SQL candidate **complète**. Il est
validé contre le catalogue au démarrage et reste fixe jusqu'au redémarrage.
À chaque décision d'ouverture, les deux politiques voient la même identité,
la même heure et les mêmes droits temporaires. L'événement d'audit
`policy_observed_difference` signale un écart, y compris un changement de
groupe justificatif ou de rôle implicite. Seule la politique active décide
et alimente la liste des accès. La comparaison précède les autres contrôles
de connexion et ne mesure aucune opération SQL.

## Accès d'urgence et revue après usage

Créer un rôle d'intervention distinct avec les seuls privilèges nécessaires.
Le rendre accessible uniquement sur demande. La procédure conserve une
approbation indépendante même en urgence. Elle dépend de la disponibilité
du service, de la base d'état et d'un approbateur.

```yaml
requestable:
  - group: oncall
    database: demo
    roles: [emergency]
    approvers: [incident-leads]
    max_ttl_secs: 300
```

Configurer le webhook des [demandes](access-requests.md) et une alerte sur
`access_approved` pour ce rôle. Exiger la référence de l'incident dans le
motif. À l'expiration, confronter le motif à la piste d'audit et aux sessions
liées à la demande. Consigner le contrôle dans un registre protégé en suivant
`examples/access-reviews.yaml`.

```sh
umask 077
pyle --json admin requests --all > requests.json
pyle --json policy review requests.json --ledger reviews.yaml
```

Exécuter ce contrôle à chaque fin d'intervention et périodiquement avec
un export administrateur complet. Il couvre **tous** les droits temporaires
présents dans l'export. Le rapport affiche les accès actifs, revus ou à
revoir. Il signale les contrôles antérieurs à l'expiration, sans référence,
attribués au demandeur ou à l'approbateur, ou portant sur un autre droit.
La commande échoue si un contrôle manque après expiration ou si le registre
est incohérent. Sans `--ledger`, elle liste les contrôles à constituer.

Le contrôle compare les noms et identifiants déclarés. Le dépôt protégé et
le processus de revue doivent authentifier le relecteur et les justificatifs.
Un export filtré ou incomplet ne peut pas démontrer l'exhaustivité de la
revue. Ne pas publier les exports d'audit ou de demandes.

## Approuver une opération PostgreSQL

Sur une cible avec [journal strict](../observability/strict.md), dédier un
rôle à une procédure sans argument du schéma protégé `pyle_actions`.
Le nom du rôle et celui de la procédure doivent être identiques. Sous la
base concernée, après avoir défini le rôle `refresh_inventory`, ajouter
le bloc suivant.

```yaml
operations:
  refresh_inventory:
    subjects: ["oidc-sub-alice"]
    mode: observe
```

Le mode initial conserve le comportement de la session et enregistre la
décision hypothétique dans `pg_operation` sans inclure le texte de la trame.
Examiner les entrées avec `allowed=false`. Configurer une règle
`policy.requestable` pour ce rôle avec un approbateur et une durée maximale.
Ne pas l'attribuer par une règle permanente. Après revue, basculer le mode
sur `require_approval` et redémarrer les passerelles après drainage.

Seul un sujet indiqué et muni d'un accord temporaire pour cette base et
ce rôle peut se connecter. L'unique requête permise sur cette connexion est
`CALL pyle_actions.refresh_inventory()`, avec un point-virgule final facultatif,
en protocole simple. L'accord autorise plusieurs appels pendant sa durée.
Le proxy contrôle la demande initiale, l'identité, les groupes encore actifs,
le verrou et l'expiration après écriture du reçu et avant transfert de chaque
appel. Les autres trames, y compris les requêtes préparées, les commandes
multiples et les paramètres, ferment la session avec `42501`. La terminaison
normale reste possible. L'audit strict inclut les tentatives refusées.

N'accorder au rôle que la connexion, l'usage du schéma et l'exécution de
cette procédure. Protéger la définition, les surcharges, le propriétaire et
le chemin de recherche de la procédure. Éviter les accès directs et retirer
les droits équivalents des autres rôles. Une opération déjà transmise peut
aboutir. Les droits du moteur et ses politiques de lignes restent nécessaires.
Les autres protocoles refusent cette configuration.
