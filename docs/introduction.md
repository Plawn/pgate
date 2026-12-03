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
| `pgate` | poste de l'utilisateur | login SSO, certificat, `db ls`, `db connect`, `db proxy`, commandes `admin` |
| `pgated` | serveur | API de contrôle (HTTP, 8080) et port PostgreSQL (mTLS, 6432) |

## Ce que pgate fait

- Authentification déléguée à Keycloak ; certificats courts signés par une CA
  interne ([`certificates.md`](certificates.md)).
- Refus par défaut : un groupe ouvre des rôles d'une base, rien d'autre n'est
  joignable ([`policy.md`](policy.md)).
- Relais transparent du protocole PostgreSQL : requêtes simples et étendues,
  `COPY`, `LISTEN`/`NOTIFY`, annulation ([`proxy.md`](proxy.md),
  [`compatibility.md`](compatibility.md)).
- Coupure d'un accès avant l'expiration du certificat : verrou d'identité,
  fermeture des sessions sur toutes les instances
  ([`revocation.md`](revocation.md)), et suivi automatique de Keycloak
  ([`keycloak-sync.md`](keycloak-sync.md)).
- Piste d'audit, journal des requêtes par base, métriques Prometheus
  ([`audit.md`](audit.md)).
- Plusieurs instances derrière un répartiteur, arrêt sans coupure sèche
  ([`deployment.md`](deployment.md)).

Ce que pgate ne fait pas est dit dans [`security.md`](security.md).

## Par où commencer

| Vous voulez | Lire |
|---|---|
| atteindre une base | [`user-guide.md`](user-guide.md), puis [`cli.md`](cli.md) |
| savoir si votre client PostgreSQL passe | [`compatibility.md`](compatibility.md) |
| essayer pgate sur votre poste | [`quickstart.md`](quickstart.md) |
| déployer `pgated` | [`deployment.md`](deployment.md), [`configuration.md`](configuration.md), [`keycloak.md`](keycloak.md) |
| écrire la politique d'accès | [`policy.md`](policy.md) |
| réagir à une panne ou à un incident | [`runbook.md`](runbook.md) |
| comprendre comment c'est construit | [`architecture.md`](architecture.md), [`security.md`](security.md), [ADR 0001](adr/0001-socle-r2e.md) |

Ce qui est connu et remis à plus tard est dans
[`TECH_DEBT.md`](https://github.com/Plawn/pgate/blob/master/TECH_DEBT.md), à
la racine du dépôt.
