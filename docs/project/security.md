# Modèle de sécurité

Ce que pgate protège, avec quels secrets, ce qu'obtient un attaquant qui en
tient un, et ce que pgate ne fait pas. Les gestes à faire en cas d'incident
sont dans le [runbook](../deploy/runbook.md#incident-de-sécurité).

## Le principe

- L'identité vient de Keycloak. `pgated` ne connaît aucun mot de passe
  d'utilisateur.
- Elle est portée par un certificat client court (8 h par défaut), signé par
  une CA interne à partir d'un jeton validé. La clé privée est générée sur le
  poste et ne le quitte pas. Le client transmet le CSR et, si la politique
  l’exige, une [preuve de création de clé TPM](../usage/enterprise.md)
  ([Certificats et CA](../reference/certificates.md#ce-que-la-ca-garantit)).
- Sur le port PostgreSQL, l'identité est celle du certificat, jamais celle du
  message de démarrage ([Port PostgreSQL](../reference/proxy.md#déroulé-dune-connexion)).
- Refus par défaut : sans règle qui nomme un groupe de l'utilisateur, la base
  et le rôle, la connexion est refusée ([Politique d'accès](../access/policy.md)).
- Les mots de passe des rôles partagés ne sortent pas de `pgated` : les
  utilisateurs ne les voient pas.
- Quand `pgated` ne peut plus savoir si une identité est verrouillée, il
  refuse ([Révocation](../access/revocation.md#si-la-base-détat-tombe)).

## Les secrets

| Secret | Qui d'autre le connaît | Ce qu'il protège | Si il fuit |
|---|---|---|---|
| Clé de la CA utilisateurs | personne | l'identité de tous les utilisateurs | n'importe qui se fabrique une identité : [rotation d'urgence](../deploy/runbook.md#la-clé-de-la-ca-a-fui) |
| Clé de la CA bases (`auth: cert`) | personne | l'accès de `pgated` aux bases en `cert` | un certificat au nom de n'importe quel rôle, pour qui peut joindre la base ([Authentification vers la base par certificat](../connections/upstream-cert-auth.md)) |
| Identité AWS de `pgated` (`auth: rds-iam`) | AWS | l'accès de `pgated` aux bases en `rds-iam` | un jeton au nom de tout rôle que sa politique IAM liste, pour qui peut joindre la base ; se retire dans IAM ([Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md)) |
| Mots de passe des rôles partagés (`auth: scram`) | la base cible | l'accès de `pgated` aux bases en `scram` | accès direct à la base, sans pgate, pour qui peut la joindre |
| URL de la base d'état | la base d'état | verrous, sessions, piste d'audit | lever des verrous, fermer des sessions |
| Secret du client `pgate-sync` | Keycloak | le compte de service qui suit Keycloak | lecture des utilisateurs du realm |
| Secret du webhook de l'annuaire | l'annuaire | `POST /api/v1/sync/users` | faire vérifier un compte tout de suite : rien n'est verrouillé que Keycloak ne confirme ([Webhook de l'annuaire](../identity/sync-webhook.md)) |
| Identité AWS de `pgated` (enregistrement) | AWS | l'écriture et la lecture de l'archive | lire le texte SQL des sessions enregistrées ; Object Lock empêche d'effacer ([Enregistrement des sessions](../observability/session-recording.md)) |
| URL du webhook des demandes d'accès | le service appelé | l'annonce d'une demande | de fausses annonces chez qui la reçoit ; aucune demande n'est approuvée par là ([Accès temporaire sur demande](../access/access-requests.md)) |
| Clé du certificat serveur | la PKI | l'authenticité du port PostgreSQL | se faire passer pour le port PostgreSQL |

Comment les monter : [Déploiement](../deploy/deployment.md#secrets). Quand les
certificats et clés sont livrés en PEM en ligne dans `application-site.yaml`
faute de secrets montés, ce fichier porte lui-même les clés privées et demande
les mêmes protections (droits d'accès, stockage chiffré) ; `pgated` ne recopie
jamais une valeur PEM en ligne dans ses messages d'erreur ni dans ses logs. La
CA utilisateurs et la CA bases ne sont jamais la même : `pgated` refuse de
démarrer sinon ([pourquoi](../connections/upstream-cert-auth.md#deux-ca-jamais-la-même)).

## Sur le poste de l'utilisateur

Par défaut, `~/.pgate` conserve le certificat public, les CA et les
métadonnées. Le trousseau du système conserve le jeton de renouvellement.
Le jeton d'accès reste en mémoire. Chaque processus pgate ou hôte du SDK
obtient sa propre clé mTLS. Sur macOS la Secure Enclave effectue les
signatures. Le mode logiciel conserve la clé en mémoire sans garantie
matérielle de non-exportabilité. Les [modes fichier](../usage/cli.md#ce-qui-est-stocké)
sont des choix explicites qui changent cette protection.

Un tunnel local exige son propre mot de passe temporaire. Quiconque peut
le lire et joindre le port peut utiliser la base et le rôle de ce tunnel.
Éviter de journaliser les URL et l'environnement de `pgate run`. Le client
local communique en clair avec pgate, qui établit le mTLS vers `pgated`.

Le [démon facultatif `pgate-agent`](../usage/agent.md) permet de limiter
une session SSO indépendante à des exécutables, des bases et des rôles.
Pour un profil classique, un programme exécuté avec le même compte peut, selon les permissions du
système, utiliser le trousseau ou lancer pgate pour obtenir sa propre session.
En cas de compromission du poste, verrouiller l'identité et désactiver le
compte dans Keycloak ([runbook](../deploy/runbook.md#un-poste-ou-un-compte-est-compromis)).

## Ce qu'un attaquant obtient

| Il tient | Il peut | Borne |
|---|---|---|
| Un certificat utilisateur et sa clé | ouvrir les bases de cette identité | expiration du certificat ; verrou d'identité (quelques secondes) |
| Un jeton d'accès Keycloak | demander des certificats pour cette identité, lister ses bases | durée du jeton ; verrou d'identité ; limite de débit par identité |
| Le jeton d'un administrateur | poser et lever des verrous, fermer des sessions, lire la piste d'audit, les sessions enregistrées (leur texte SQL) et les demandes d'accès — aucune base | durée du jeton ; être admin de pgate n'ouvre aucune base et ne suffit pas à approuver une demande |
| Le jeton d'un approbateur | approuver ou refuser les demandes des rôles dont son groupe est approbateur | durée du jeton ; jamais sa propre demande ; durée maximale fixée par la politique ([Accès temporaire sur demande](../access/access-requests.md)) |
| Un accès réseau au port PostgreSQL, sans certificat | rien : refus `28000` avant toute autre étape | limites de sessions et de poignées de main |
| Un accès réseau au port PostgreSQL, PROXY protocol activé | choisir l'adresse qui figurera dans l'audit — pas son identité | le port ne doit être joignable que par le répartiteur |
| Un accès réseau direct à l'API, `trust_forwarded_for` activé | falsifier son adresse (`X-Forwarded-For`) dans l'audit et les limites par adresse | l'API ne doit être joignable que par le reverse proxy |
| Un accès réseau à l'API, sans jeton | lire les routes publiques : où se connecter, quelles CA accepter, version | aucune ne révèle une base, un rôle ou une identité |
| Une clé d'annulation devinée | annuler une requête d'une autre session | clé aléatoire, propre au proxy ; toute autre clé est ignorée |
| Un accès réseau direct à une base cible | rien sans mot de passe de rôle ou certificat de la CA bases | `pg_hba.conf` : n'accepter ces rôles que depuis `pgated` ([Politique d'accès](../access/policy.md#côté-base-cible)) |

Une base inconnue, un rôle inconnu et un refus de la politique donnent la
même réponse : on n'apprend pas quelles bases existent.

## Délais de coupure

| Événement | Effet | Délai |
|---|---|---|
| `pgate admin lock` | plus de certificat, plus de connexion, sessions fermées | moins de 5 s sur toutes les instances ([Révocation](../access/revocation.md#fonctionnement)) |
| Compte désactivé ou groupe retiré dans Keycloak | verrou ou retrait du groupe | `interval_secs` (30 s) plus quelques secondes ([Suivi de Keycloak](../identity/keycloak-sync.md)) |
| Accès temporaire arrivé à son terme | la session ouverte par cet accès est fermée, le rôle refusé | à l'échéance ([Accès temporaire sur demande](../access/access-requests.md)) |
| Rien de tout cela | le certificat expire | `cert_ttl_secs` (8 h) |
| Base d'état injoignable | nouvelles connexions et certificats refusés | après `max_staleness_secs` (15 s) |

Une session ne survit pas à son certificat : elle est fermée à l'échéance.

## La console web

Un jeton d'administrateur dans un navigateur est plus exposé que dans le
trousseau de la CLI. La [console](../observability/console.md) ne reçoit donc que des jetons
d'un client à elle, que `pgated` refuse sur toute route qui écrit : volé, un
tel jeton lit ce que lit `pgate admin` jusqu'à son expiration, et ne
verrouille, ne ferme ni n'approuve rien. La page vient du binaire, sans
ressource tierce, sous une *Content-Security-Policy* qui interdit le script en
ligne et l'encadrement. `pgate.console.enabled: false` la retire.

## Ce que pgate ne fait pas

- **Il ne limite pas ce qu'un rôle fait dans la base.** Les droits se règlent
  dans PostgreSQL ; pgate choisit seulement sous quel rôle on entre.
- **Il n'isole pas les utilisateurs côté base.** Les rôles sont partagés : la
  base voit le rôle, pas la personne. L'identité est dans la piste d'audit de
  `pgated`.
- **Il ne révoque pas un certificat précis.** Pas de révocation par numéro de
  série : le verrou porte sur l'identité entière.
- **Il ne ferme pas les sessions sur un changement de politique.** Le
  fichier de politique n'est consulté qu'à la connexion. Ce qui ferme une
  session ouverte : un verrou, un groupe retiré dans Keycloak, la fin d'un
  accès temporaire, l'expiration du certificat.
- **Il ne suit pas Keycloak sans le client `pgate-sync`.** Secret vide : un
  compte désactivé garde ses accès jusqu'à l'expiration de son certificat.
- **Il ne protège pas une base joignable sans lui.** Le mot de passe partagé
  suffit alors à le contourner : c'est `pg_hba.conf` et le réseau qui
  l'empêchent.
- **Il n'authentifie ni `/metrics` ni `/health`.** Ces routes restent sur le
  réseau interne ; seuls `/api/` et `/console` sont publiés
  ([Déploiement](../deploy/deployment.md#répartiteur)).
- **Il ne chiffre pas l'API.** Elle est servie en HTTP : TLS se termine sur
  le reverse proxy placé devant.
- **Il ne résiste à un ordinateur quantique que pour l'échange de clés.** Le
  trafic du port PostgreSQL et celui vers les cibles sont protégés par un
  échange hybride quand les deux bouts le connaissent ; les signatures (CA,
  certificats, jetons) restent classiques
  ([Échange de clés post-quantique](../connections/post-quantum.md)).
- **Il ne journalise pas les requêtes par défaut.** Activé par base, le
  journal contient le texte SQL, littéraux compris, mais jamais les valeurs
  des paramètres liés ni les résultats
  ([Audit et observabilité](../observability/audit.md#journal-des-requêtes)).
- **Il n'enregistre pas les sessions par défaut, et jamais leurs résultats.**
  Activé par base, l'enregistrement garde le texte SQL, le statut, la durée
  et le nombre de lignes dans un bucket S3 sous Object Lock ; il ne retient
  pas le relais, une perte est comptée et auditée, pas empêchée
  ([Enregistrement des sessions](../observability/session-recording.md#ce-qui-peut-manquer)).
- **Il ne vérifie pas lui-même un second facteur.** `require_acr` compare
  le niveau que Keycloak a écrit dans le token ; ce que ce niveau exige se
  règle dans le realm, et il vaut pour tout le certificat, pas pour chaque
  connexion ([Authentification renforcée par base](../access/step-up.md#limites)).
- **Il ne vérifie pas l'adresse annoncée par un répartiteur.** L'en-tête
  PROXY protocol et `X-Forwarded-For` sont crus tels quels quand ils sont
  activés.
- **Il ne verrouille pas le compte dans Keycloak.** Le verrou pgate ne
  protège que pgate.

Les limites de chaque fonction sont listées dans sa page :
[Port PostgreSQL](../reference/proxy.md#limites-connues),
[Révocation](../access/revocation.md#limites-connues),
[Suivi de Keycloak](../identity/keycloak-sync.md#limites-connues),
[Authentification vers la base par certificat](../connections/upstream-cert-auth.md#limites),
[Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md#limites),
[Enregistrement des sessions](../observability/session-recording.md#limites),
[Authentification renforcée par base](../access/step-up.md#limites).
