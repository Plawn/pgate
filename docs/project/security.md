# Modèle de sécurité

Ce que pyle protège, avec quels secrets, ce qu'obtient un attaquant qui en
tient un, et ce que pyle ne fait pas. Les gestes à faire en cas d'incident
sont dans le [runbook](../deploy/runbook.md#incident-de-sécurité).

## Le principe

- L'identité vient du [fournisseur OIDC](../identity/oidc-scim.md). `pyled` ne connaît aucun mot de passe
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
- Les mots de passe des rôles partagés ne sortent pas de `pyled` : les
  utilisateurs ne les voient pas.
- Quand `pyled` ne peut plus savoir si une identité est verrouillée, il
  refuse ([Révocation](../access/revocation.md#si-la-base-détat-tombe)).

## Les secrets

| Secret | Qui d'autre le connaît | Ce qu'il protège | Si il fuit |
|---|---|---|---|
| Clé de la CA utilisateurs | `pyled` ou le [KMS](../deploy/kms-signers.md) | l'identité de tous les utilisateurs | n'importe qui se fabrique une identité : [rotation d'urgence](../deploy/runbook.md#la-clé-de-la-ca-a-fui) |
| Clé de la CA bases (`auth: cert`) | `pyled` ou le KMS | l'accès de `pyled` aux bases en `cert` | un certificat au nom de n'importe quel rôle, pour qui peut joindre la base ([Authentification vers la base par certificat](../connections/upstream-cert-auth.md)) |
| Identité AWS de `pyled` (`auth: rds-iam`) | AWS | l'accès de `pyled` aux bases en `rds-iam` | un jeton au nom de tout rôle que sa politique IAM liste, pour qui peut joindre la base ; se retire dans IAM ([Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md)) |
| Mots de passe des rôles partagés | la cible et le [coffre éventuel](../deploy/secrets.md) | l'accès de `pyled` aux bases en `scram` ou `password` | accès direct à la base, sans pyle, pour qui peut la joindre |
| URL de la base d'état | la base d'état | verrous, sessions, piste d'audit | lever des verrous, fermer des sessions |
| Secret du client `pyle-sync` | Keycloak | le compte de service qui suit Keycloak | lecture des utilisateurs du realm |
| Secret du webhook de l'annuaire | l'annuaire | `POST /api/v1/sync/users` | faire vérifier un compte tout de suite : rien n'est verrouillé que Keycloak ne confirme ([Webhook de l'annuaire](../identity/sync-webhook.md)) |
| Identité AWS de `pyled` (enregistrement) | AWS | l'écriture et la lecture de l'archive | lire le texte SQL des sessions enregistrées ; Object Lock empêche d'effacer ([Enregistrement des sessions](../observability/session-recording.md)) |
| URL du webhook des demandes d'accès | le service appelé | l'annonce d'une demande | de fausses annonces chez qui la reçoit ; aucune demande n'est approuvée par là ([Accès temporaire sur demande](../access/access-requests.md)) |
| Clé du certificat serveur | la PKI | l'authenticité du port PostgreSQL | se faire passer pour le port PostgreSQL |

Comment les monter : [Déploiement](../deploy/deployment.md#secrets). Quand les
certificats et clés sont livrés en PEM en ligne dans `application-site.yaml`
faute de secrets montés, ce fichier porte lui-même les clés privées et demande
les mêmes protections (droits d'accès, stockage chiffré) ; `pyled` ne recopie
jamais une valeur PEM en ligne dans ses messages d'erreur ni dans ses logs. La
CA utilisateurs et la CA bases ne sont jamais la même : `pyled` refuse de
démarrer sinon ([pourquoi](../connections/upstream-cert-auth.md#deux-ca-jamais-la-même)).

## Sur le poste de l'utilisateur

Par défaut, `~/.pyle` conserve le certificat public, les CA et les
métadonnées. Le trousseau du système conserve le jeton de renouvellement.
Le jeton d'accès reste en mémoire. Le SDK expose les jetons OIDC et le
vérificateur PKCE via `oidc::Token`. Utiliser `expose()` uniquement au moment
de transmettre le secret. Ce changement de type demande une adaptation
des clients de bas niveau. Le type masque le débogage et efface sa mémoire
à la destruction. Cela ne couvre ni les copies de la pile HTTP ni celles
effectuées par le programme appelant.

Les champs `user_code` et `verification_uri` de `oidc::DevicePrompt`
utilisent aussi `Token`, et `verification_uri_complete` utilise
`Option<Token>`. Appeler `prompt.user_code.expose()` uniquement au moment
d’afficher la consigne à l’utilisateur. Le code interne de l’appareil reste
privé. Les erreurs OIDC reprennent un code connu ou le statut HTTP. Les
descriptions libres de l’émetteur peuvent contenir des identifiants.

Le champ Rust `Tunnel.local_password` attend désormais un
`Option<secrecy::SecretString>`. Pour construire un tunnel à la main,
utiliser `Some(password.into())` avec une chaîne possédée. L’accès par
`Connection::password()` reste inchangé. Éviter de journaliser la valeur
renvoyée ou l’URL de connexion qui la contient.

Chaque processus pyle ou hôte du SDK
obtient sa propre clé mTLS. Sur macOS la Secure Enclave effectue les
signatures. Le mode logiciel conserve la clé en mémoire sans garantie
matérielle de non-exportabilité. Les [modes fichier](../usage/cli.md#ce-qui-est-stocké)
sont des choix explicites qui changent cette protection.

Un tunnel local exige son propre mot de passe temporaire. Quiconque peut
le lire et joindre le port peut utiliser la base et le rôle de ce tunnel.
Éviter de journaliser les URL et l'environnement de `pyle run`. Le client
local communique en clair avec pyle, qui établit le mTLS vers `pyled`.

Le [démon facultatif `pyle-agent`](../usage/agent.md) permet de limiter
une session SSO indépendante à des exécutables, des bases et des rôles.
Pour un profil classique, un programme exécuté avec le même compte peut, selon les permissions du
système, utiliser le trousseau ou lancer pyle pour obtenir sa propre session.
En cas de compromission du poste, verrouiller l'identité et désactiver le
compte dans Keycloak ([runbook](../deploy/runbook.md#un-poste-ou-un-compte-est-compromis)).

## Ce qu'un attaquant obtient

| Il tient | Il peut | Borne |
|---|---|---|
| Un certificat utilisateur et sa clé | ouvrir les bases de cette identité | expiration du certificat ; verrou d'identité (quelques secondes) |
| Un jeton d'accès Keycloak | demander des certificats pour cette identité, lister ses bases | durée du jeton ; verrou d'identité ; limite de débit par identité |
| Le jeton d'un administrateur | poser et lever des verrous, fermer des sessions, lire la piste d'audit, les sessions enregistrées (leur texte SQL) et les demandes d'accès — aucune base | durée du jeton ; être admin de pyle n'ouvre aucune base et ne suffit pas à approuver une demande |
| Le jeton d'un approbateur | approuver ou refuser les demandes des rôles dont son groupe est approbateur | durée du jeton ; jamais sa propre demande ; durée maximale fixée par la politique ([Accès temporaire sur demande](../access/access-requests.md)) |
| Un accès réseau au port PostgreSQL, sans certificat | rien : refus `28000` avant toute autre étape | limites de sessions et de poignées de main |
| Un accès réseau au port PostgreSQL, PROXY protocol activé | choisir l'adresse qui figurera dans l'audit — pas son identité | le port ne doit être joignable que par le répartiteur |
| Un accès réseau direct à l'API, `trust_forwarded_for` activé | falsifier son adresse (`X-Forwarded-For`) dans l'audit et les limites par adresse | l'API ne doit être joignable que par le reverse proxy |
| Un accès réseau à l'API, sans jeton | lire les routes publiques : où se connecter, quelles CA accepter, version | aucune ne révèle une base, un rôle ou une identité |
| Une clé d'annulation devinée | annuler une requête d'une autre session | clé aléatoire, propre au proxy ; toute autre clé est ignorée |
| Un accès réseau direct à une base cible | rien sans mot de passe de rôle ou certificat de la CA bases | `pg_hba.conf` : n'accepter ces rôles que depuis `pyled` ([Politique d'accès](../access/policy.md#côté-base-cible)) |

Une base inconnue, un rôle inconnu et un refus de la politique donnent la
même réponse : on n'apprend pas quelles bases existent.

## Délais de coupure

| Événement | Effet | Délai |
|---|---|---|
| `pyle admin lock` | plus de certificat, plus de connexion, sessions fermées | moins de 5 s sur toutes les instances ([Révocation](../access/revocation.md#fonctionnement)) |
| Compte désactivé ou groupe retiré dans Keycloak | verrou ou retrait du groupe | `interval_secs` (30 s) plus quelques secondes ([Suivi de Keycloak](../identity/keycloak-sync.md)) |
| Accès temporaire arrivé à son terme | la session ouverte par cet accès est fermée, le rôle refusé | à l'échéance ([Accès temporaire sur demande](../access/access-requests.md)) |
| Rien de tout cela | le certificat expire | `cert_ttl_secs` (8 h) |
| Base d'état injoignable | nouvelles connexions et certificats refusés | après `max_staleness_secs` (15 s) |

Une session ne survit pas à son certificat : elle est fermée à l'échéance.

## La console web

Un jeton d'administrateur dans un navigateur est plus exposé que dans le
trousseau de la CLI. La [console](../observability/console.md) ne reçoit donc que des jetons
d'un client distinct, limité à la lecture par défaut. Activer une action et
attribuer son rôle dédié expose aussi cette action au vol du jeton. Les
contrôles métier restent obligatoires. Les verrous et les certificats restent
inaccessibles en écriture. La page vient du binaire, sans
ressource tierce, sous une *Content-Security-Policy* qui interdit le script en
ligne et l'encadrement. `pyle.console.enabled: false` la retire.

Réserver `follow_ssh` aux personnes autorisées à lire les sorties de
terminal. Un programme distant peut y afficher des données sensibles,
même après masquage. Le rôle `simulate` donne accès au catalogue.
Les groupes fournis au simulateur sont hypothétiques et ne prouvent
aucune appartenance dans l’annuaire.

## Ce que pyle ne fait pas

- **Les privilèges du rôle dépendent du moteur.** Les [opérations PostgreSQL
  soumises à approbation](../access/policy-review.md#approuver-une-opération-postgresql)
  ajoutent un contrôle pour les rôles dédiés à une procédure.
- **Il n'isole pas les utilisateurs côté base.** Les rôles sont partagés : la
  base voit le rôle, pas la personne. L'identité est dans la piste d'audit de
  `pyled`.
- **La révocation par numéro de série est réservée aux [délégations](../usage/cli-run.md#consulter-et-révoquer-une-délégation).**
  Pour les autres certificats, révoquer le [poste](../usage/devices.md)
  ou verrouiller l'identité entière.
- **Il ne ferme pas les sessions sur un changement de politique.** Le
  fichier de politique n'est consulté qu'à la connexion. Ce qui ferme une
  session ouverte : un verrou, un groupe retiré dans Keycloak, la fin d'un
  accès temporaire, l'expiration du certificat.
- **Il ne suit pas Keycloak sans le client `pyle-sync`.** Secret vide : un
  compte désactivé peut garder ses accès jusqu'à l'expiration de son
  certificat, sauf révocation par [SCIM](../identity/oidc-scim.md) ou verrou manuel.
- **Il ne protège pas une base joignable sans lui.** Le mot de passe partagé
  suffit alors à le contourner : c'est `pg_hba.conf` et le réseau qui
  l'empêchent.
- **Il n'authentifie ni `/metrics` ni `/health`.** Ces routes restent sur le
  réseau interne. Publier uniquement les routes utiles aux clients et à l’annuaire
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
- **Il ne verrouille pas le compte dans Keycloak.** Le verrou pyle ne
  protège que pyle.

Les limites de chaque fonction sont listées dans sa page :
[Port PostgreSQL](../reference/proxy.md#limites-connues),
[Révocation](../access/revocation.md#limites-connues),
[Suivi de Keycloak](../identity/keycloak-sync.md#limites-connues),
[Authentification vers la base par certificat](../connections/upstream-cert-auth.md#limites),
[Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md#limites),
[Enregistrement des sessions](../observability/session-recording.md#limites),
[Authentification renforcée par base](../access/step-up.md#limites).

## Secrets en mémoire et dépendances

Le serveur utilise `secrecy::SecretString` pour les mots de passe amont,
l’URL du stockage, les secrets de synchronisation et de notification,
les jetons Vault, SCIM, MDM et SIEM et les sources de clés privées.
L’accès au texte demande une opération explicite. Le contenu de ces objets
est effacé à la libération. Les tests de configuration vérifient le masquage
dans les deux formats de `Debug`.

### Inventaire des données sensibles

| Données | Protection et point de sortie |
|---|---|
| Clés privées X.509 et OpenSSH | `GeneratedCa.key_pem` et `GeneratedSshCa.private_key_openssh` sont des `SecretString`. Importer `secrecy::ExposeSecret` pour les transmettre au parseur ou les écrire dans un fichier protégé. |
| Mots de passe et jetons de base | Le SDK et le proxy conservent les secrets de tunnel, mots de passe et jetons IAM sous forme protégée. `RdsIam::token` renvoie un `SecretString`. Le pilote et le processus lancé par `run` peuvent en faire des copies. |
| Codes OIDC et bail local | L’agent sérialise le mot de passe dans le seul champ prévu par son protocole privé. Les tampons de lecture et d’écriture IPC sont effacés à la libération. Le trousseau, les fichiers de profil et les échanges HTTP ont leurs propres durées de vie. |
| Annulation PostgreSQL | `CancelKey.secret` utilise `SecretSlice<u8>`. Le client reçoit sa clé dans `BackendKeyData`. Une annulation sur une autre instance traverse le canal de notification de la base d’état. Réserver son accès aux passerelles. |
| Points de terminaison | Les URL personnalisées de JWKS, de synchronisation Keycloak, de MDM, de Vault, de KMS, de stockage, des webhooks et des collecteurs HTTP sont masquées dans la configuration. Les bibliothèques réseau traitent les adresses en clair. L’émetteur OIDC et les adresses de découverte sont publics et ne doivent contenir aucun secret. |

Les champs Rust de configuration concernés acceptent une chaîne convertie
avec `.into()`. Le format YAML reste identique. Pour la synchronisation
Keycloak, renseigner l’adresse finale du service. Le client refuse les
redirections HTTP pour garder les identifiants sur l’hôte prévu.

Le chargeur emprunte les clés PEM intégrées à la configuration et place
le contenu des fichiers de clés dans un secret effacé après lecture par
le parseur. Ses erreurs de lecture indiquent le type de clé et l’erreur
système sans reproduire la source.

Cette protection reste locale à l’objet. Elle ne nettoie pas automatiquement
le YAML d’origine, les variables d’environnement, les chaînes temporaires
produites par un parseur, les en-têtes HTTP, les tampons des bibliothèques
TLS ou les données persistées par le client. Protéger les fichiers, journaux,
exports de diagnostic et vidages mémoire en conséquence. Le SDK utilise le
trousseau natif du système sans remplacer le trousseau par défaut de
l’application qui l’embarque.

### Contrôles de compilation

Clippy vérifie notamment les copies implicites, les grands tableaux sur
la pile et les soustractions de durée dans le workspace. Les crates
`pyle-ca`, `pyle-policy` et `pyle-audit` exigent une implémentation de
`Debug` pour leurs types publics. Les signataires et journaux omettent les
clés. Les exceptions à `unwrap_used` dans `pyle-testkit` se limitent aux
modules de simulation et précisent leur raison.

Le verrou Cargo fixe les versions. `deny.toml` limite les sources au registre
standard et à db-kit, fixé sur une révision Git. Les chemins locaux sans
version sont réservés aux crates du workspace. Les licences autorisées
couvrent les dépendances présentes, y compris les données Unicode et les
certificats. Vérifier les obligations de redistribution à chaque ajout.
Les exceptions pour `chrono` et `unsafe-libyaml` portent sur leur maintenance.
Les réexaminer au plus tard le 31 janvier 2027 et les supprimer à la migration
des derniers consommateurs, notamment r2e. Le contrôle `cargo audit` continue
à signaler ces avertissements.

## Journal strict et bastion

La [clé de signature du journal](../observability/strict.md) constitue une
nouvelle racine de confiance locale. Distribuer la clé publique par un canal
distinct et comparer les sessions vérifiées à un inventaire indépendant.
Un serveur compromis qui possède la clé de signature peut produire de
nouveaux reçus. Une indisponibilité du volume peut interrompre les sessions
sur les cibles concernées.

Le [bastion SSH](../usage/ssh.md) sépare les CA client et amont. L’identité
cliente, le compte système et la destination d’un transfert sont contrôlés
séparément. Un tunnel autorisé donne accès au service distant sans inspection
de son protocole. Les entrées de terminal peuvent contenir des secrets.
Conserver la capture de saisie désactivée sauf besoin explicite.

## Émetteur de jobs

Le [mode workload](../usage/workloads.md) réserve l'instance à un émetteur
et à une seule règle d'identité. Le dépôt ou le compte, les droits de
modification du workflow, le runner et le groupe configuré deviennent une
frontière de confiance. La fenêtre est liée à l'émission initiale. Il faut
isoler la CA, les cibles et le stockage de cette instance.

Les [certificats délégués](../usage/cli-run.md) portent le sujet du parent
et un périmètre signé. La restriction couvre le certificat et son tunnel.
Isoler l'agent du profil parent reste une responsabilité du système hôte.

En [mode délégué](../usage/agent.md#déléguer-un-rôle-en-lecture-seule),
`pyle-agent` garde en mémoire le jeton d’accès OIDC courant pour demander
les certificats des tunnels. Il le remplace au renouvellement. Le tunnel
reçoit uniquement sa propre identité TLS. Le canal local livre un port
et un mot de passe temporaire au client autorisé. L’agent vérifie à nouveau
l’exécutable après la confirmation et après l’émission. Le serveur connaît
la portée signée et les preuves du poste. Le libellé de l’application et
la confirmation locale ne constituent pas une attestation du processus
auprès du serveur.

## Worker privé

Le [worker PostgreSQL](../deploy/worker.md) ouvre uniquement des connexions
sortantes. Le couple de certificats dédié identifie le trajet. Le worker
peut interrompre ou retarder le trafic. Conserver une CA PostgreSQL distincte
et vérifier le nom de la base pour protéger les échanges de bout en bout.
Une clé de worker compromise impose son remplacement et la fermeture du
trajet sur la passerelle. Ne pas réutiliser cette clé sur une autre cible.

## Collecte des reçus

Le [collecteur S3](../observability/strict.md) lit les reçus et la clé
publique. Il ne doit pas recevoir la clé de signature. Séparer son identité
de celle du serveur et des administrateurs du bucket. Conserver les
identifiants de versions retournés dans un registre indépendant. Une
compromission du collecteur peut retarder la livraison ou masquer une
version. Rapprocher les versions vérifiées et les identifiants de session
issus de la piste centrale avant toute suppression locale.
