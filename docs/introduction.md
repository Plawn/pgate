# pgate

pgate donne accès à des bases PostgreSQL derrière le SSO Keycloak de
l'entreprise, à la manière de Teleport. Personne ne reçoit de mot de passe de
base de données.

1. L'utilisateur lance `pgate login` et s'identifie dans son navigateur.
2. `pgated` lui signe un certificat client valable quelques heures (8 h par
   défaut), qui porte son identité et ses groupes.
3. Avec ce certificat, il ouvre ses bases à travers `pgated`, qui applique une
   politique *groupes Keycloak → (base, rôle PostgreSQL)* et relaie vers la
   base cible.

## Les deux programmes

| Programme | Où | Rôle |
|---|---|---|
| `pgate` | poste de l'utilisateur | login SSO, certificat, commandes `db` (`ls`, `connect`, `env`, `proxy`, `query`, `schema`), `run`, `mcp`, `request`, `admin` |
| `pgated` | serveur | API de contrôle (HTTP, 8080), port PostgreSQL (mTLS, 6432), console web (`/console`) |

## Ce que pgate fait

- Authentification déléguée à Keycloak ; certificats courts signés par une CA
  interne ([Certificats et CA](reference/certificates.md)).
- Refus par défaut : un groupe ouvre des rôles d'une base, rien d'autre n'est
  joignable ([Politique d'accès](access/policy.md)).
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
- Console web en lecture seule pour les administrateurs : sessions, verrous,
  audit, demandes ([Console web](observability/console.md)).
- Limites de débit sur l'API de contrôle ([Limites de débit](access/rate-limits.md)).
- Pour les développeurs : un fichier `.pgate.toml` par dépôt
  ([Fichier projet `.pgate.toml`](usage/project-file.md)), `pgate run` qui lance une
  application avec ses `DATABASE_URL` et un mot de passe temporaire par tunnel
  ([`pgate run`](usage/cli-run.md)), des sorties `--json`
  ([Sorties JSON](usage/cli-json.md)).
- Pour les agents : `pgate mcp`, un serveur MCP en lecture seule
  ([Agents de code](usage/mcp.md)), et un plugin Claude Code
  ([Claude Code avec pgate](usage/claude-code.md)).
- Plusieurs instances derrière un répartiteur, arrêt sans coupure sèche
  ([Déploiement](deploy/deployment.md)).

Ce que pgate ne fait pas est dit dans [Modèle de sécurité](project/security.md).

## Par où commencer

| Vous voulez | Lire |
|---|---|
| atteindre une base | [Guide utilisateur](usage/user-guide.md), puis [CLI `pgate`](usage/cli.md) |
| lancer une application, un ORM, une migration | [`pgate run`](usage/cli-run.md), [Fichier projet `.pgate.toml`](usage/project-file.md) |
| brancher un agent (Claude Code) | [Claude Code avec pgate](usage/claude-code.md), [Agents de code](usage/mcp.md) |
| demander un rôle que vous n'avez pas | [Accès temporaire sur demande](access/access-requests.md) |
| savoir si votre client PostgreSQL passe | [Compatibilité des clients](usage/compatibility.md) |
| essayer pgate sur votre poste | [Démarrage rapide en local](deploy/quickstart.md) |
| déployer `pgated` | [Déploiement](deploy/deployment.md), [Configuration de référence](deploy/configuration.md), [Keycloak](identity/keycloak.md) |
| écrire la politique d'accès | [Politique d'accès](access/policy.md) |
| administrer : verrous, sessions, audit, demandes | [Administration](usage/cli-admin.md), [Console web](observability/console.md) |
| enregistrer les sessions d'une base | [Enregistrement des sessions](observability/session-recording.md) |
| réagir à une panne ou à un incident | [Runbook](deploy/runbook.md) |
| comprendre comment c'est construit | [Architecture](project/architecture.md), [Modèle de sécurité](project/security.md), [ADR 0001](project/adr/0001-socle-r2e.md) |
| suivre l'ouverture à Doris et ClickHouse | [Feuille de route — Doris et ClickHouse](project/roadmap/multi-engines.md) |

Ce qui est connu et remis à plus tard est dans
[`TECH_DEBT.md`](https://github.com/Plawn/pgate/blob/master/TECH_DEBT.md), à
la racine du dépôt.
