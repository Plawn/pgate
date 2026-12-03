# Déployer `pgated`

Ce guide part de l'image publiée et arrive à plusieurs instances derrière un
répartiteur. Un exemple complet pour Docker Swarm et Traefik est dans
[`deploy/swarm/`](../deploy/swarm/stack.yml) ; ce qui casse en production et
comment s'en sortir est dans [`runbook.md`](runbook.md).

## Ce qu'il faut autour

| Dépendance | Rôle | Si elle tombe |
|---|---|---|
| Keycloak | login des utilisateurs, groupes ([`keycloak.md`](keycloak.md)) | plus de nouveau certificat ; les certificats valides et les sessions continuent |
| Base d'état (PostgreSQL) | verrous, sessions, annonces entre instances ([`revocation.md`](revocation.md)) | échec fermé après 15 s : plus de connexion ni de certificat |
| Bases cibles | ce que les utilisateurs atteignent | `08006` sur la base concernée, les autres ne sont pas touchées |

La base d'état doit être **la même pour toutes les instances** et aussi
disponible que le service : sans elle personne n'entre. `pgated` y crée ses
tables au démarrage ; un rôle propriétaire d'une base vide suffit.

## L'image

`ghcr.io/plawn/pgated`, construite par la CI à partir du
[`Dockerfile`](../Dockerfile) :

| Tag | Contenu |
|---|---|
| `0.1.0`, `0.1` | une version (tag git `v0.1.0`) |
| `edge`, `sha-<commit>` | la branche `master` |

Elle contient `pgated`, la glibc et les CA publiques (distroless) : ni shell,
ni gestionnaire de paquets. Le processus tourne sous l'utilisateur `nonroot`
(uid 65532), dans `/etc/pgate`, d'où il lit sa configuration.

| Port | |
|---|---|
| `8080` | API de contrôle, `/health`, `/healthz`, `/readyz`, `/metrics` (HTTP en clair : TLS se termine devant) |
| `6432` | port PostgreSQL (mTLS, terminé par `pgated`) |

Le contrôle de santé de l'image est `pgated health` : il interroge
`/health` sur la boucle locale (`R2E_SERVER_PORT` si le port a été changé).

La CLI `pgate` n'est pas dans l'image : voir [`user-guide.md`](user-guide.md).

## Configuration

Trois couches, de la plus générale à la plus précise :

1. `/etc/pgate/application.yaml`, dans l'image
   ([`deploy/application.yaml`](../deploy/application.yaml)) : les valeurs de
   production communes à tous les sites.
2. `/etc/pgate/application-site.yaml`, **à monter** : les bases cibles et la
   politique, posées par-dessus le premier clé par clé
   ([exemple](../deploy/swarm/application-site.yaml)). N'importe quelle clé
   de `pgate.*` peut y être redéfinie.
3. Les variables d'environnement ci-dessous.

Dans les deux fichiers, `${VAR}` lit une variable, `${VAR:défaut}` avec une
valeur de repli, et `${file:/chemin}` le contenu d'un fichier (un secret).
Une variable sans défaut qui manque arrête le démarrage en la nommant.

| Variable | Défaut | |
|---|---|---|
| `PGATE_AUTH_ISSUER` | — (obligatoire) | `https://<keycloak>/realms/<realm>` |
| `PGATE_STORE_URL` | — (obligatoire) | `postgres://…` de la base d'état ; ou `pgate.store.url: ${file:…}` dans le fichier du site |
| `PGATE_PG_TLS_CERT`, `PGATE_PG_TLS_KEY` | `/run/secrets/pgate_pg_tls_{cert,key}` | certificat serveur du port PostgreSQL |
| `PGATE_PG_TLS_CA` | vide | CA de ce certificat, si les postes ne la connaissent pas déjà |
| `PGATE_PG_PUBLIC_HOST` | hôte de l'API | nom par lequel les clients atteignent le port PostgreSQL |
| `PGATE_PG_PROXY_PROTOCOL` | `false` | voir [Répartiteur](#répartiteur) |
| `PGATE_PG_DRAIN_TIMEOUT_SECS` | `30` | voir [Arrêt et mise à jour](#arrêt-et-mise-à-jour) |
| `PGATE_CA_CERT`, `PGATE_CA_KEY` | `/run/secrets/pgate_user_ca_{cert,key}` | CA des certificats utilisateurs |
| `PGATE_DATABASE_CA_CERT`, `PGATE_DATABASE_CA_KEY` | aucune | CA des certificats que `pgated` présente aux bases en `auth: cert` ([`upstream-cert-auth.md`](upstream-cert-auth.md)) |
| `PGATE_KEYCLOAK_SYNC_SECRET` | vide | secret du client `pgate-sync` ; vide = Keycloak n'est pas suivi ([`keycloak-sync.md`](keycloak-sync.md)) |
| `PGATE_KEYCLOAK_ADMIN_URL` | dérivée de l'issuer | |
| `PGATE_POLICY_FILE` | vide | règles relues sur `SIGHUP` ([`proxy.md`](proxy.md#rechargement-à-chaud)) |
| `PGATE_API_TRUST_FORWARDED_FOR` | `false` | `true` si l'API n'est joignable **que** par un reverse proxy qui écrase `X-Forwarded-For` |
| `PGATE_LOG_FORMAT` | `json` | |
| `R2E_SERVER_PORT` | `8080` | port de l'API |

Le détail de chaque section : [`proxy.md`](proxy.md) (listener, bases,
politique), [`api.md`](api.md), [`certificates.md`](certificates.md),
[`revocation.md`](revocation.md), [`keycloak-sync.md`](keycloak-sync.md).

## Secrets

| Secret | Qui d'autre le connaît | Si il fuit |
|---|---|---|
| Clé de la CA utilisateurs | personne | n'importe qui se fabrique une identité : [rotation d'urgence](runbook.md#la-clé-de-la-ca-a-fui) |
| Mots de passe des rôles partagés | la base cible | accès direct à la base, sans pgate, pour qui peut la joindre |
| URL de la base d'état | la base d'état | lever des verrous, fermer des sessions |
| Secret du client `pgate-sync` | Keycloak | lecture des utilisateurs du realm |
| Clé du certificat serveur | la PKI | se faire passer pour le port PostgreSQL |

Aucun ne passe par une variable d'environnement dans l'exemple : ce sont des
fichiers (`/run/secrets/…`), montés en lecture pour l'uid 65532 seulement, que
la configuration lit par chemin ou par `${file:…}`. Les mots de passe des
rôles partagés ne sortent jamais de `pgated` : les utilisateurs ne les voient
pas, et la base cible ne devrait accepter ces rôles que depuis les instances
([`proxy.md`](proxy.md#côté-base-cible)).

Créer la CA des certificats utilisateurs, une fois, sur un poste de confiance :

```sh
docker run --rm -u "$(id -u)" -v "$PWD:/out" ghcr.io/plawn/pgated:0.1 \
    ca init --cert /out/user-ca.crt --key /out/user-ca.key
docker secret create pgate_user_ca_cert user-ca.crt
docker secret create pgate_user_ca_key user-ca.key
shred -u user-ca.key          # la seule copie est maintenant le secret
```

## Répartiteur

Deux flux, deux traitements :

- **API** (`8080`) : HTTP. Le répartiteur termine HTTPS avec un certificat que
  les postes reconnaissent. Ne publier que `/api/` : `/metrics` et `/health`
  n'ont pas d'authentification.
- **Port PostgreSQL** (`6432`) : **TCP brut, sans terminaison TLS**. C'est
  `pgated` qui termine TLS, parce que c'est lui qui vérifie le certificat du
  client ; un répartiteur qui déchiffrerait ferait disparaître l'identité. Un
  client PostgreSQL commence en clair (`SSLRequest`) : il n'y a pas de SNI sur
  lequel router, il faut un port dédié.

N'importe quelle instance peut servir n'importe quelle connexion ; aucune
affinité n'est nécessaire, y compris pour `Ctrl+C` (voir plus bas).

### Adresse du client

Derrière un répartiteur TCP, toutes les connexions viennent de lui : l'audit
nommerait le répartiteur. Avec `PGATE_PG_PROXY_PROTOCOL=true`, `pgated` lit
l'en-tête PROXY protocol (v1 ou v2) que le répartiteur place devant chaque
connexion et retient l'adresse qu'il annonce.

- L'en-tête devient **obligatoire** : une connexion qui n'en a pas est fermée.
  Activer des deux côtés en même temps.
- Il est **cru sans preuve** : le port ne doit être joignable que par le
  répartiteur (réseau overlay, groupe de sécurité). Quiconque atteint le port
  directement choisit l'adresse qui figurera dans l'audit — pas son identité,
  qui vient toujours du certificat.
- Les sondes du répartiteur (`LOCAL` en v2, `UNKNOWN` en v1) sont acceptées.

| Répartiteur | Réglage |
|---|---|
| Traefik | `traefik.tcp.services.<nom>.loadbalancer.proxyprotocol.version: "2"` |
| HAProxy | `server pgated1 10.0.0.11:6432 send-proxy-v2 check` |
| AWS NLB | attribut du groupe cible `proxy_protocol_v2.enabled` |
| nginx (`stream`) | `proxy_protocol on;` |

Côté API, l'équivalent est `X-Forwarded-For`
(`PGATE_API_TRUST_FORWARDED_FOR=true`), avec la même condition.

## Plusieurs instances

Rien à configurer de plus que la base d'état commune. Ce qui est partagé :

| | Comment |
|---|---|
| Verrous, retraits de groupes | écrits dans la base d'état, annoncés par `NOTIFY` : appliqués partout dans la seconde, au pire après `resync_secs` (3 s) |
| Sessions ouvertes | chaque instance déclare les siennes : `pgate admin sessions` les liste toutes, `sessions kill` atteint la bonne |
| Annulation (`Ctrl+C`) | la demande arrive sur une connexion à part, donc peut-être sur une autre instance : elle est relayée à celle qui tient la session ([`proxy.md`](proxy.md#annulation-ctrlc)) |
| Suivi de Keycloak | une seule instance interroge Keycloak à la fois (bail) ; une autre prend le relais si elle disparaît |
| Limites de débit de l'API | comptées dans la base d'état, donc communes aux instances ; activer `api.trust_forwarded_for` pour que la limite par adresse voie le client et non le répartiteur ([`api.md`](api.md#limite-de-débit)) |

Ce qui ne l'est pas, et doit donc être **identique** sur toutes : la
configuration, la CA, la politique. Une politique dans un fichier
(`PGATE_POLICY_FILE`) se recharge instance par instance (`SIGHUP` à chacune) ;
entre les deux, deux instances peuvent répondre différemment.

`max_sessions` (512) vaut par instance.

## Arrêt et mise à jour

Sur `SIGTERM`, une instance :

1. cesse d'accepter des connexions (le répartiteur la voit fermée) ;
2. laisse aux sessions ouvertes `drain_timeout_secs` (30 s) pour finir — une
   session qui se termine d'elle-même n'attend pas ;
3. ferme celles qui restent avec `FATAL 57P01 this pgate instance is shutting
   down` et l'indice de se reconnecter, puis leur laisse
   `shutdown_timeout_secs` (5 s) ;
4. s'arrête. Pendant tout ce temps les verrous s'appliquent encore.

Le client se reconnecte et tombe sur une autre instance ; son certificat est
toujours valable, il n'y a pas de nouveau login. Une transaction en cours au
moment de la fermeture est annulée par PostgreSQL.

Deux réglages à accorder :

- **le délai de grâce de l'orchestrateur doit dépasser
  `drain_timeout_secs + shutdown_timeout_secs`** (Swarm : `stop_grace_period`,
  Kubernetes : `terminationGracePeriodSeconds`), sinon il tue avant la fin ;
- mise à jour **une instance à la fois**, la nouvelle démarrée et saine avant
  l'arrêt de l'ancienne (Swarm : `parallelism: 1`, `order: start-first`).

`drain_timeout_secs` est un compromis : plus long, moins de requêtes
interrompues ; mais une mise à jour dure au moins ce temps par instance tant
qu'il reste des sessions ouvertes (un pool de connexions ne se ferme jamais
seul). Pour des traitements longs (`pg_dump`), l'allonger — et le délai de
grâce avec lui.

## Renouveler le certificat serveur

Le certificat du port PostgreSQL est lu au démarrage : le remplacer, puis
redémarrer les instances une à une. Si sa **CA** change et qu'elle est
distribuée par `pgated` (`PGATE_PG_TLS_CA`), les postes la récupèrent au
prochain `pgate login` ; pour éviter une coupure, fournir pendant la
transition un bundle contenant l'ancienne et la nouvelle.

## Rotation de la CA utilisateurs

Sur une seule instance, deux étapes suffisent
([`certificates.md`](certificates.md#rotation-de-la-ca)). Avec plusieurs
instances mises à jour l'une après l'autre, il y a un moment où l'une signe
déjà avec la nouvelle CA quand l'autre ne la connaît pas encore : les
certificats tout neufs seraient refusés une fois sur deux. D'où **trois
phases**, chacune étant une mise à jour progressive ordinaire :

| Phase | `ca.cert` / `ca.key` | `ca.trusted` | Effet |
|---|---|---|---|
| 0 — avant | ancienne | — | |
| 1 — faire connaître | ancienne | nouvelle | toutes les instances acceptent déjà la nouvelle CA, aucune ne signe avec |
| 2 — basculer | nouvelle | ancienne | les nouveaux certificats viennent de la nouvelle CA ; ceux de l'ancienne restent acceptés |
| 3 — retirer | nouvelle | — | au plus tôt une durée de certificat (`cert_ttl_secs`, 8 h) après la fin de la phase 2 |

Ne passer à la phase suivante qu'une fois **toutes** les instances sur la
précédente.

```sh
# Nouvelle CA, sur un poste de confiance.
docker run --rm -u "$(id -u)" -v "$PWD:/out" ghcr.io/plawn/pgated:0.1 \
    ca init --cert /out/user-ca-2.crt --key /out/user-ca-2.key
docker secret create pgate_user_ca_cert_2 user-ca-2.crt
docker secret create pgate_user_ca_key_2 user-ca-2.key
shred -u user-ca-2.key
```

Un secret Swarm ne se modifie pas : chaque phase change les secrets attachés
au service et le fichier du site.

```yaml
# Phase 1 — application-site.yaml
pgate:
  ca:
    trusted: [/run/secrets/pgate_user_ca_cert_2]

# Phase 2
pgate:
  ca:
    cert: /run/secrets/pgate_user_ca_cert_2
    key: /run/secrets/pgate_user_ca_key_2
    trusted: [/run/secrets/pgate_user_ca_cert]

# Phase 3
pgate:
  ca:
    cert: /run/secrets/pgate_user_ca_cert_2
    key: /run/secrets/pgate_user_ca_key_2
```

Après la phase 3, supprimer les secrets de l'ancienne CA
(`docker secret rm pgate_user_ca_cert pgate_user_ca_key`). Les utilisateurs
ne voient rien : leur certificat en cours reste accepté jusqu'à son
expiration, le suivant vient de la nouvelle CA.

Si la clé a fui, ne pas suivre ces phases : voir le
[runbook](runbook.md#la-clé-de-la-ca-a-fui).

## Docker Swarm

[`deploy/swarm/stack.yml`](../deploy/swarm/stack.yml) assemble ce qui
précède : deux instances, Traefik devant les deux ports, secrets, délai de
grâce, mise à jour une à une.

```sh
# Secrets (une fois)
docker secret create pgate_pg_tls_cert pgate.example.com.crt
docker secret create pgate_pg_tls_key pgate.example.com.key
printf 'postgres://pgate:…@state-db.internal/pgate' | docker secret create pgate_store_url -
printf '…' | docker secret create pgate_keycloak_sync_secret -
docker secret create pgate_app_db_ca app-db-ca.crt
printf '…' | docker secret create pgate_app_ro_password -
printf '…' | docker secret create pgate_app_rw_password -

# Bases et politique du site : deploy/swarm/application-site.yaml
docker stack deploy -c deploy/swarm/stack.yml pgate
```

Traefik doit avoir un point d'entrée pour le port PostgreSQL
(`--entryPoints.pgate.address=:6432`) en plus de celui de HTTPS.

Changer `application-site.yaml` : un `config` Swarm ne se modifie pas non
plus ; renommer la source (`pgate_site_2`) et redéployer déclenche la mise à
jour progressive.

Vérifier :

```sh
docker service ps pgate_pgated                  # 2/2, healthy
curl -s https://pgate.example.com/api/v1/info
pgate login --server https://pgate.example.com
pgate db ls
```

## Supervision

Le détail est dans [`audit.md`](audit.md).

- `/health` et `/healthz` : vivacité, utilisée par le contrôle de santé de
  l'image. `/readyz` : `503` quand la base d'état ou Keycloak ne répondent
  pas — pour l'alerte et les mises à jour progressives, **pas** pour
  redémarrer l'instance ([pourquoi](audit.md#sondes)).
- `/metrics` (Prometheus) : sessions, connexions refusées par raison,
  latences, certificats, verrous ([liste](audit.md#métriques)), requêtes de
  l'API et suivi de Keycloak
  ([alerte conseillée](keycloak-sync.md#métriques-et-alerte)). À collecter
  instance par instance, depuis le réseau interne.
- Logs sur la sortie standard, en JSON. La cible `pgate::audit` porte les
  événements de sécurité : `cert_issued`, `pg_session_start`,
  `pg_session_end`, `pg_access_denied`, `identity_locked`,
  `groups_withdrawn`… À conserver à part des logs techniques. Les mêmes
  événements sont écrits dans la base d'état (90 jours par défaut) et se
  lisent avec `pgate admin audit`.
- À surveiller dans les logs : `state store unreachable` (plus personne
  n'entre), `cannot follow Keycloak` (la révocation automatique est
  suspendue), `pg_upstream_failed` (une base cible ne répond pas).
