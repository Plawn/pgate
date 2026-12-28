# Pyle

Pyle donne accès à PostgreSQL, MySQL 8.0, ClickHouse, Apache Doris et
[SSH](usage/ssh.md) avec le SSO de l'entreprise. Les utilisateurs n'ont
pas besoin de connaître les mots de passe des comptes sur les bases.

1. L'utilisateur lance `pyle login` et s'identifie dans son navigateur
   auprès de [Keycloak](identity/keycloak.md) ou d'un [autre fournisseur OIDC](identity/oidc-scim.md).
2. `pyled` signe un certificat client qui porte l'identité et les groupes
   de l'utilisateur. Sa durée de validité par défaut est de huit heures.
3. À chaque connexion SQL, `pyled` vérifie que l'utilisateur peut accéder
   à la base demandée sous le rôle choisi, puis ouvre la connexion à la cible.

## Les programmes

| Programme | Où | Rôle |
|---|---|---|
| [`pyle`](usage/cli.md) | Poste de l'utilisateur | Connexion SSO, accès SQL et SSH, lancement de commandes, demandes d'accès et administration. |
| [`pyle-agent`](usage/agent.md) | Poste de l'utilisateur | Démon facultatif qui ouvre des tunnels pour les exécutables autorisés. |
| [`pyled`](project/architecture.md) | Serveur | API de contrôle, ports SQL, bastion SSH et console web. |

## Ce que pyle fait

- [Certificats courts](reference/certificates.md) signés localement ou
  via [Vault Transit ou AWS KMS](deploy/kms-signers.md). La [gestion des
  postes](usage/devices.md) peut exiger une preuve MDM ou TPM.
- [Politique d'accès](access/policy.md) avec refus par défaut. Une règle
  peut ouvrir les mêmes rôles sur plusieurs bases.
- Un rôle peut être ouvert sur demande, pour un temps, après l'accord d'un
  approbateur ([Accès temporaire sur demande](access/access-requests.md)) ; une base peut
  exiger un login plus fort ou plus récent ([Authentification renforcée par base](access/step-up.md)).
- Relais transparent du protocole PostgreSQL en mTLS avec échange de clés
  post-quantique hybride ([Échange de clés post-quantique](connections/post-quantum.md)) :
  requêtes simples et étendues, `COPY`, `LISTEN`/`NOTIFY`, annulation
  ([Port PostgreSQL](reference/proxy.md), [Compatibilité des clients](usage/compatibility.md)).
- Coupure d'un accès avant l'expiration du certificat : verrou d'identité,
  fermeture des sessions sur toutes les instances
  ([Révocation](access/revocation.md)), et suivi automatique de Keycloak
  ([Suivi de Keycloak](identity/keycloak-sync.md)).
- Aucun mot de passe de base à stocker, si la cible le permet : certificat
  par session ([Authentification vers la base par certificat](connections/upstream-cert-auth.md)) ou jeton IAM
  RDS ([Jeton IAM vers Amazon RDS et Aurora](connections/upstream-rds-iam.md)).
- Piste d'audit, journal des requêtes par base, métriques Prometheus
  ([Audit et observabilité](observability/audit.md)) ; ce que chaque client dit être
  (`application_name`) y est gardé. Enregistrement des sessions d'une base
  dans un bucket S3, rejouable ([Enregistrement des sessions](observability/session-recording.md)).
- Console web en lecture seule par défaut pour les administrateurs : sessions, verrous,
  audit, demandes ([Console web](observability/console.md)).
- Limites de débit sur l'API de contrôle ([Limites de débit](access/rate-limits.md)).
- Pour les développeurs : un fichier `.pyle.toml` par dépôt
  ([Fichier projet `.pyle.toml`](usage/project-file.md)), `pyle run` qui lance une
  application avec ses `DATABASE_URL` et un mot de passe temporaire par tunnel
  ([`pyle run`](usage/cli-run.md)), des sorties `--json`
  ([Sorties JSON](usage/cli-json.md)).
- Pour les agents : `pyle mcp`, un serveur MCP en lecture seule
  ([Agents de code](usage/mcp.md)), et un plugin Claude Code
  ([Claude Code avec pyle](usage/claude-code.md)).
- Plusieurs instances derrière un répartiteur, arrêt sans coupure sèche
  ([Déploiement](deploy/deployment.md)).

Ce que pyle ne fait pas est dit dans [Modèle de sécurité](project/security.md).

## Par où commencer

| Vous voulez | Lire |
|---|---|
| atteindre une base | [Guide utilisateur](usage/user-guide.md), puis [CLI `pyle`](usage/cli.md) |
| lancer une application, un ORM, une migration | [`pyle run`](usage/cli-run.md), [Fichier projet `.pyle.toml`](usage/project-file.md) |
| brancher un agent (Claude Code) | [Claude Code avec pyle](usage/claude-code.md), [Agents de code](usage/mcp.md) |
| demander un rôle que vous n'avez pas | [Accès temporaire sur demande](access/access-requests.md) |
| savoir si votre client PostgreSQL passe | [Compatibilité des clients](usage/compatibility.md) |
| essayer pyle sur votre poste | [Démarrage rapide en local](deploy/quickstart.md) |
| déployer `pyled` | [Déploiement](deploy/deployment.md), [Configuration de référence](deploy/configuration.md), [Keycloak](identity/keycloak.md) |
| configurer plusieurs bases | [Bases et instances](deploy/databases.md), [MySQL, ClickHouse et Doris](connections/multi-engines.md) |
| renouveler les mots de passe des rôles | [Infisical et HTTP/JSON](deploy/secrets.md) |
| écrire et vérifier la politique d'accès | [Politique d'accès](access/policy.md), [tests et rejeu](access/policy-review.md) |
| administrer : verrous, sessions, audit, demandes | [Administration](usage/cli-admin.md), [Console web](observability/console.md) |
| enregistrer les sessions d'une base | [Enregistrement des sessions](observability/session-recording.md) |
| réagir à une panne ou à un incident | [Runbook](deploy/runbook.md) |
| comprendre comment c'est construit | [Architecture](project/architecture.md), [Modèle de sécurité](project/security.md), [ADR 0001](project/adr/0001-socle-r2e.md) |
| intégrer Pyle à un client Rust | [SDK Rust](connections/multi-engines.md#sdk-et-développement) |

Ce qui est connu et remis à plus tard est dans
[`TECH_DEBT.md`](https://github.com/Plawn/pgate/blob/master/TECH_DEBT.md), à
la racine du dépôt.
