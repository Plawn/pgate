# Déployer `pgated`

Ce guide part de l'image publiée et arrive à plusieurs instances derrière un
répartiteur. Un exemple complet pour Docker Swarm et Traefik est dans
[`deploy/swarm/`](https://github.com/Plawn/pgate/blob/master/deploy/swarm/stack.yml) ; ce qui casse en production et
comment s'en sortir est dans [Runbook](runbook.md).

## Ce qu'il faut autour

| Dépendance | Rôle | Si elle tombe |
|---|---|---|
| Keycloak | login des utilisateurs, groupes ([Keycloak](../identity/keycloak.md)) | plus de nouveau certificat ; les certificats valides et les sessions continuent |
| Base d'état (PostgreSQL) | verrous, sessions, annonces entre instances ([Révocation](../access/revocation.md)) | échec fermé après 15 s : plus de connexion ni de certificat |
| Bases cibles | ce que les utilisateurs atteignent | `08006` sur la base concernée, les autres ne sont pas touchées |
| Bucket S3 sous Object Lock, si une base a `record_sessions` ([Enregistrement des sessions](../observability/session-recording.md)) | archive des sessions enregistrées | les sessions continuent, ce qui s'exécute n'est plus enregistré ([runbook](runbook.md#larchive-des-enregistrements-est-en-panne)) |
| Webhook des demandes d'accès, facultatif ([Accès temporaire sur demande](../access/access-requests.md)) | prévenir les approbateurs | les demandes sont créées quand même, personne n'est prévenu |

La base d'état doit être **la même pour toutes les instances** et aussi
disponible que le service : sans elle personne n'entre. `pgated` y crée ses
tables au démarrage ; un rôle propriétaire d'une base vide suffit.

## L'image

`ghcr.io/plawn/pgated`, construite par la CI à partir du
[`Dockerfile`](https://github.com/Plawn/pgate/blob/master/Dockerfile) :

| Tag | Contenu |
|---|---|
| `0.1.1`, `0.1` | une version (tag git `v0.1.1`) |
| `edge`, `sha-<commit>` | la branche `master` |

Elle contient `pgated`, la glibc et les CA publiques (distroless) : ni shell,
ni gestionnaire de paquets. Le processus tourne sous l'utilisateur `nonroot`
(uid 65532), dans `/etc/pgate`, d'où il lit sa configuration.

| Port | |
|---|---|
| `8080` | API de contrôle, `/health`, `/healthz`, `/readyz`, `/metrics` (HTTP en clair : TLS se termine devant) |
| `6432` | port PostgreSQL (mTLS, terminé par `pgated`) |

Le contrôle de santé de l'image est `pgated health` : il interroge
`/health` sur la boucle locale (`--port`, ou `R2E_SERVER_PORT`, si le port
a été changé). Sans sous-commande, ou avec `serve`, `pgated` sert.

La CLI `pgate` n'est pas dans l'image : voir [Guide utilisateur](../usage/user-guide.md).

## Configuration

Trois couches, de la plus générale à la plus précise :

1. `/etc/pgate/application.yaml`, dans l'image
   ([`deploy/application.yaml`](https://github.com/Plawn/pgate/blob/master/deploy/application.yaml)) : les valeurs de
   production communes à tous les sites.
2. `/etc/pgate/application-site.yaml`, **à monter** : les bases cibles et la
   politique, posées par-dessus le premier clé par clé
   ([exemple](https://github.com/Plawn/pgate/blob/master/deploy/swarm/application-site.yaml)). N'importe quelle clé
   de `pgate.*` peut y être redéfinie.
3. Les variables d'environnement ci-dessous.

Dans les deux fichiers, `${VAR}` lit une variable, `${VAR:défaut}` avec une
valeur de repli, et `${file:/chemin}` le contenu d'un fichier (un secret).
Une variable sans défaut qui manque arrête le démarrage en la nommant.

Les variables et leurs défauts, et le détail de chaque clé, sont dans
[Configuration de référence](configuration.md#variables-denvironnement). Deux
variables n'ont pas de défaut dans l'image et doivent être fournies :
`PGATE_AUTH_ISSUER` (`https://<keycloak>/realms/<realm>`) et
`PGATE_STORE_URL` (ou `pgate.store.url: ${file:…}` dans le fichier du site).

Ce qui ne s'active que si on le règle, chacun avec sa page :

| Fonction | Variables de l'image | Page |
|---|---|---|
| Suivi de Keycloak | `PGATE_KEYCLOAK_SYNC_SECRET`, `PGATE_SYNC_WEBHOOK_SECRET` | [Suivi de Keycloak](../identity/keycloak-sync.md), [Webhook de l'annuaire](../identity/sync-webhook.md) |
| Bases sans mot de passe (`auth: cert`) | `PGATE_DATABASE_CA_CERT`, `PGATE_DATABASE_CA_KEY` | [Authentification vers la base par certificat](../connections/upstream-cert-auth.md) |
| Bases RDS (`auth: rds-iam`) | l'identité AWS de l'instance | [Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md) |
| Enregistrement des sessions | `PGATE_RECORDING_BUCKET`, `_PREFIX`, `_REGION`, `_ENDPOINT` | [Enregistrement des sessions](../observability/session-recording.md) |
| Demandes d'accès | `PGATE_ACCESS_WEBHOOK_URL`, et la politique | [Accès temporaire sur demande](../access/access-requests.md) |
| Console web (active par défaut) | `PGATE_CONSOLE_ENABLED` | [Console web](../observability/console.md) |

## Secrets

Ce que protège chaque secret et ce que vaut sa fuite :
[Modèle de sécurité](../project/security.md#les-secrets).

Aucun ne passe par une variable d'environnement dans l'exemple : ce sont des
fichiers (`/run/secrets/…`), montés en lecture pour l'uid 65532 seulement, que
la configuration lit par chemin ou par `${file:…}`. Les mots de passe des
rôles partagés ne sortent jamais de `pgated` : les utilisateurs ne les voient
pas, et la base cible ne devrait accepter ces rôles que depuis les instances
([Politique d'accès](../access/policy.md#côté-base-cible)).

Créer la CA des certificats utilisateurs, une fois, sur un poste de confiance :

```sh
docker run --rm -u "$(id -u)" -v "$PWD:/out" ghcr.io/plawn/pgated:0.1 \
    ca init --cert /out/user-ca.crt --key /out/user-ca.key
docker secret create pgate_user_ca_cert user-ca.crt
docker secret create pgate_user_ca_key user-ca.key
shred -u user-ca.key          # la seule copie est maintenant le secret
```

### Sans fichiers montés : PEM en ligne

Quand la plateforme ne permet pas de monter de fichiers ni de secrets Docker
(un fournisseur de configuration qui ne livre que du YAML ou des variables
d'environnement), toutes les clés PEM acceptent le contenu directement en
ligne dans `application-site.yaml` via un bloc YAML `|` — toute valeur qui
commence par `-----BEGIN` (espaces de tête ignorés) est interprétée comme un
PEM plutôt que comme un chemin :

```yaml
pgate:
  listener:
    tls_cert: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
    tls_key: |
      -----BEGIN PRIVATE KEY-----
      ...
      -----END PRIVATE KEY-----
  ca:
    cert: |
      -----BEGIN CERTIFICATE-----
      ...
      -----END CERTIFICATE-----
    key: |
      -----BEGIN PRIVATE KEY-----
      ...
      -----END PRIVATE KEY-----
  databases:
    app:
      host: app-db.internal
      tls_ca: |
        -----BEGIN CERTIFICATE-----
        ...
        -----END CERTIFICATE-----
```

Dans ce cas, `application-site.yaml` porte lui-même les clés privées et doit
être protégé comme un secret (lecture seule pour l'uid 65532, jamais commité
en clair). En cas d'erreur de lecture ou de démarrage, `pgated` affiche
`inline PEM` à la place de la valeur pour ne jamais exposer de clé.

## Répartiteur

Deux flux, deux traitements :

- **API** (`8080`) : HTTP. Le répartiteur termine HTTPS avec un certificat que
  les postes reconnaissent. Ne publier que `/api/` et, pour la
  [console web](../observability/console.md), `/console` : `/metrics` et `/health` n'ont pas
  d'authentification. Sans `/console` publié, la console est injoignable ;
  autant l'éteindre alors (`PGATE_CONSOLE_ENABLED=false`).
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
| Annulation (`Ctrl+C`) | la demande arrive sur une connexion à part, donc peut-être sur une autre instance : elle est relayée à celle qui tient la session ([Port PostgreSQL](../reference/proxy.md#annulation-ctrlc)) |
| Suivi de Keycloak | une seule instance interroge Keycloak à la fois (bail) ; une autre prend le relais si elle disparaît |
| Limites de débit de l'API | comptées dans la base d'état, donc communes aux instances ; activer `api.trust_forwarded_for` pour que la limite par adresse voie le client et non le répartiteur ([API de contrôle](../reference/api.md#limite-de-débit)) |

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

Avec plusieurs instances, la rotation se fait en trois phases, chacune étant
une mise à jour progressive ordinaire : voir
[Rotation de la CA utilisateurs](ca-rotation.md). Si la clé a fui, suivre le
[runbook](runbook.md#la-clé-de-la-ca-a-fui).

## Docker Swarm

[`deploy/swarm/stack.yml`](https://github.com/Plawn/pgate/blob/master/deploy/swarm/stack.yml) assemble ce qui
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

Le détail est dans [Audit et observabilité](../observability/audit.md).

- `/health` et `/healthz` : vivacité, utilisée par le contrôle de santé de
  l'image. `/readyz` : `503` quand la base d'état ou Keycloak ne répondent
  pas — pour l'alerte et les mises à jour progressives, **pas** pour
  redémarrer l'instance ([pourquoi](../observability/audit.md#sondes)).
- `/metrics` (Prometheus) : sessions, connexions refusées par raison,
  latences, certificats, verrous ([liste](../observability/audit.md#métriques)), requêtes de
  l'API et suivi de Keycloak
  ([alerte conseillée](../identity/keycloak-sync.md#métriques-et-alerte)),
  enregistrements perdus (`pgate_recording_dropped_total`). À collecter
  instance par instance, depuis le réseau interne
  ([`deploy/prometheus/scrape.yml`](https://github.com/Plawn/pgate/blob/master/deploy/prometheus/scrape.yml)).
  Un tableau de bord Grafana et des règles d'alertes VictoriaMetrics / Prometheus
  sont fournis :
  [`deploy/grafana/pgate.json`](https://github.com/Plawn/pgate/blob/master/deploy/grafana/pgate.json)
  et [`deploy/victoriametrics/alerts.yml`](https://github.com/Plawn/pgate/blob/master/deploy/victoriametrics/alerts.yml).
- Logs sur la sortie standard, en JSON. La cible `pgate::audit` porte les
  événements de sécurité : `cert_issued`, `pg_session_start`,
  `pg_session_end`, `pg_access_denied`, `identity_locked`,
  `groups_withdrawn`… À conserver à part des logs techniques. Les mêmes
  événements sont écrits dans la base d'état (90 jours par défaut) et se
  lisent avec `pgate admin audit`.
- À surveiller dans les logs : `state store unreachable` (plus personne
  n'entre), `cannot follow Keycloak` (la révocation automatique est
  suspendue), `pg_upstream_failed` (une base cible ne répond pas),
  `recording_lost` (une base enregistrée ne l'est plus).
