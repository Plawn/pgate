# Audit et observabilité

Qui s'est connecté à quoi, sous quel rôle, quand, pour combien de temps — et
comment savoir si une instance va bien. Tout ce qui suit vaut par instance ;
la piste d'audit, elle, est commune quand il y a une base d'état.

## La piste d'audit

Chaque événement de sécurité est émis une fois et va à deux endroits :

- **les logs** de l'instance, sur la cible `pyle::audit` (JSON sur la sortie
  standard en production), comme avant ;
- **la base d'état**, table `pgate_audit`, où `pyle admin audit` le
  retrouve depuis n'importe quelle instance.

| Événement | Quand | Champs propres |
|---|---|---|
| `cert_issued` | un certificat est émis | `serial`, `not_after`, `client_ip`, `acr`, `auth_time` |
| `cert_refused` | une demande de certificat est refusée : identité verrouillée, verrous inconnus | `reason`, `client_ip` |
| `cert_rate_limited`, `api_rate_limited` | une identité dépasse son budget de certificats, de requêtes | `retry_after_secs` |
| `auth_rate_limited` | une adresse présente trop de jetons refusés | `client_ip`, `retry_after_secs` |
| `pg_authenticated` | un certificat est accepté sur le port PostgreSQL | `peer`, `serial`, `role` |
| `pg_auth_failed` | une connexion est refusée avant la session | `reason`, `peer`, `role` |
| `pg_access_denied` | la politique refuse la base ou le rôle | `peer`, `role`, `withdrawn` |
| `pg_step_up_required` | la base demande un niveau d'authentification ou un login plus récent ([Authentification renforcée par base](../access/step-up.md)) | `reason` (`acr`, `auth_age`), `peer`, `serial`, `role`, `required_acr`, `acr`, `max_auth_age_secs`, `auth_age_secs` |
| `console_opened`, `console_refused`, `console_write_refused` | un administrateur ouvre la [console web](console.md) ; quelqu'un qui ne peut pas y entrer s'y connecte ; le serveur bloque une action de la console | `method`, `path`, `peer` pour le dernier |
| `pg_upstream_failed` | la base cible ne répond pas ou refuse | `peer`, `role`, `error` |
| `pg_session_start` | une session est ouverte | `peer`, `serial`, `role`, `group`, `request` (la demande approuvée qui a ouvert le rôle, sinon absent), `recorded`, `application_name` |
| `pg_session_end` | elle se termine | `reason`, `started_at`, `duration_ms`, `bytes_from_client`, `bytes_to_client`, `peer`, `serial`, `role`, `group` |
| `pg_query` | une requête passe ([si demandé](#journal-des-requêtes)) | `kind`, `statement`, `truncated`, `role` |
| `identity_locked`, `identity_unlocked` | un verrou est posé ou levé | `author` ; `reason` pour un verrou, et `sessions_closed` quand un administrateur le pose |
| `session_kill_requested`, `session_killed`, `session_withdrawn`, `groups_withdrawn` | une fermeture de session est demandée ou exécutée par un administrateur, ou provoquée par le suivi de Keycloak | selon le cas |
| `access_requested`, `access_approved`, `access_denied`, `access_expired` | un accès temporaire est demandé, accordé, refusé, arrive à son terme ([Accès temporaire sur demande](../access/access-requests.md#audit)) | `request`, `role`, `reason` et `ttl_secs` ou `author`, `expires_at` |
| `recording_stored` | l'enregistrement d'une session est complet dans l'archive ([Enregistrement des sessions](session-recording.md)) | `role`, `segments`, `statements`, `bytes`, `lost` |
| `recording_lost` | des requêtes d'une session enregistrée n'ont pas pu l'être | `reason` (`queue_full`, `archive`, `not_followed`), `role`, `statements`, `detail` ; `not_followed` n'a que `session` et `reason` |
| `recording_read` | un administrateur relit un enregistrement | `segment`, `segments`, `author` |
| `policy_reloaded`, `policy_reload_failed` | la politique est relue | `rules` (règles et rôles sur demande) ; `error` |

Tous portent `sub`, `username`, `session` et `database` quand ils ont un
sens, l'heure et l'instance qui les a vus. `session` est l'identifiant que
montre `pyle admin sessions` : il relie le début d'une session, sa fin et
ses requêtes. `serial` relie une session au certificat qui l'a ouverte, donc
au `cert_issued` et à l'adresse d'où il a été demandé.

`application_name` de `pg_session_start` est ce que le client dit être dans
son message de démarrage : `psql`, `DBeaver`, `pyle-cli/query`,
`pyle-mcp/claude-code`… Il sert à distinguer les sessions d'un agent de
celles d'une personne. C'est une **déclaration, pas une preuve** : le client
l'écrit comme il veut, n'importe qui peut se dire `psql`. Il est coupé à 63
octets (la limite de PostgreSQL), sur une frontière de caractère, et ses
caractères de contrôle sont remplacés par `?`. Absent quand le client n'en
donne pas. La base cible le reçoit tel que le client l'a envoyé.

La CLI `pyle` met le sien devant celui du client : `pyle-cli/proxy DBeaver`
pour une connexion par `pyle db proxy`, `pyle-cli/query` et
`pyle-cli/schema` pour `pyle db query` et `pyle db schema`
([CLI `pyle`](../usage/cli.md#interroger-depuis-un-script-ou-un-agent)),
`pyle-mcp/<client>` pour les sessions d'un agent de code
([Agents de code](../usage/mcp.md)).

Pour retrouver les sessions d'une application, l'API prend un filtre
`application`, une partie de l'`application_name` sans tenir compte de la
casse (`?application=pyle-mcp/`), que la console propose
([API de contrôle](../reference/api.md#get-apiv1adminaudit), [Console web](console.md)). Il ne
retient que les `pg_session_start` ; le reste d'une session se lit ensuite
par `--session`.

`reason` de `pg_session_end` : `closed` (un des deux côtés a fermé),
`connection_lost`, `shutdown` (arrêt de l'instance), `revoked` (verrou),
`killed`, `membership_changed`, `certificate_expired`, `access_expired`
(fin d'un accès temporaire), `delegation_ended` ou `operation_denied`.

### La lire

```sh
pyle admin audit --user alice --since 24h
pyle admin audit --session 3f2a…            # une session et ses requêtes
pyle admin audit --event pg_access_denied --database app --since 7d
pyle admin audit --user alice --since 30d --limit 1000 --json > alice.json
```

Filtres : `--user`, `--sub`, `--event`, `--database`, `--session` (égalité
exacte), `--since`. Les plus récents d'abord, 100 par défaut, 1000 au plus ;
`--json` écrit un seul document, `{"version":1,"persisted":…,"events":[…]}`,
les événements du plus ancien au plus récent (auparavant, un objet JSON par
ligne)
([Sorties JSON](../usage/cli-json.md#pyle-admin-audit)). Côté API :
`GET /api/v1/admin/audit` ([API de contrôle](../reference/api.md#get-apiv1adminaudit)). Pour
davantage, la table `pgate_audit` se lit en SQL.

### Ce qui est garanti, ce qui ne l'est pas

- L'écriture en base ne ralentit ni ne bloque une session : les événements
  sont mis en file et écrits toutes les secondes, par lots. Une instance
  tuée net (`SIGKILL`) perd au plus la dernière seconde **en base** ; les
  logs, eux, l'ont.
- Base d'état en panne : les événements attendent en mémoire (20 000 au
  plus) et sont écrits à son retour. Au-delà, les plus anciens sont
  abandonnés et comptés dans `pyle_audit_dropped_total` — ils restent dans
  les logs. Garder les logs `pyle::audit` reste donc la référence.
- Sans base d'état (`PYLE_STORE_URL` vide) ou avec `pyle.audit.store:
  false`, rien n'est conservé : `pyle admin audit` montre les 1000 derniers
  événements de l'instance qui répond, et le dit.
- La table n'est protégée que par les droits de la base d'état : qui peut y
  écrire peut réécrire la piste. Pour une preuve, exporter les logs vers un
  stockage en ajout seul.

### Rétention

```yaml
pyle:
  audit:
    store: true          # false : logs seulement
    retention_days: 90   # 0 : tout garder
```

Chaque instance supprime une fois par heure ce qui a dépassé la durée.

## Journal des requêtes

Désactivé par défaut. Par base :

```yaml
pyle:
  databases:
    app:
      host: pg-app.internal
      tls_ca: /etc/pyle/app-ca.crt
      log_queries: true
      log_queries_max_bytes: 4096   # au-delà le texte est coupé, truncated=true
```

Chaque requête envoyée à cette base devient un événement `pg_query`, avec
l'utilisateur, la session et le rôle : `kind=query` pour le protocole
simple, `kind=parse` pour une requête préparée (journalisée quand elle est
préparée, pas à chaque exécution).

**Ce texte peut contenir des données sensibles.** Les valeurs des paramètres
liés (`$1`, `$2`…) ne sont jamais lues. Mais ce qui est écrit dans le SQL
lui-même est journalisé tel quel : `WHERE email = 'a@b.c'`,
`ALTER ROLE … PASSWORD '…'`, les littéraux d'un `INSERT`. Avant d'activer :

- restreindre la lecture de la base d'état et des logs à ceux qui peuvent
  voir ces données ; la rétention vaut aussi pour elles ;
- préférer l'activer sur les bases où l'accès est exceptionnel (production)
  plutôt que partout ;
- compter le volume : une ligne par requête.

Les données d'un `COPY`, les résultats et les réponses de la base ne sont
pas journalisés. Le relais n'attend pas le journal : une requête n'est ni
retardée ni refusée parce qu'elle n'a pas pu être écrite.

Pour savoir aussi comment la base a répondu (statut, durée, nombre de
lignes), et le garder dans une archive que personne ne modifie : l'
[enregistrement des sessions](session-recording.md).

## Métriques

`GET /metrics`, format Prometheus, à collecter instance par instance depuis
le réseau interne.

| Métrique | Type | Sens |
|---|---|---|
| `pyle_pg_sessions_active{database}` | jauge | sessions relayées en ce moment |
| `pyle_pg_connections_accepted_total{database}` | compteur | sessions ouvertes |
| `pyle_pg_connections_refused_total{reason}` | compteur | connexions refusées sur le port PostgreSQL |
| `pyle_pg_handshake_duration_seconds` | histogramme | de l'acceptation TCP au certificat vérifié |
| `pyle_pg_upstream_connect_duration_seconds{database,outcome}` | histogramme | connexion et authentification sur la base cible (`ok`, `failed`) |
| `pyle_certs_issued_total` | compteur | certificats émis |
| `pyle_readiness_checks_total{dependency,outcome}` | compteur | sondes réellement effectuées par dépendance et résultat, hors cache |
| `pyle_certs_refused_total{reason}` | compteur | demandes refusées (identité verrouillée…) |
| `pyle_locks_active` | jauge | verrous en vigueur |
| `pyle_audit_dropped_total` | compteur | événements d'audit qui n'ont pas atteint la base d'état |
| `pyle_recording_dropped_total{reason}` | compteur | requêtes absentes d'un enregistrement de session (`queue_full`, `archive`) |
| `pyle_recording_unfollowed_total` | compteur | sessions enregistrées que `pyled` a cessé de suivre avant leur fin |
| `pyle_recording_segments_total`, `pyle_recording_bytes_total` | compteur | segments d'enregistrement écrits dans l'archive, et leur taille compressée |
| `pyle_directory_sync_*` | — | [suivi de Keycloak](../identity/keycloak-sync.md#métriques-et-alerte) |

`reason` de `pyle_pg_connections_refused_total` : les raisons de
`pg_auth_failed` (`no_tls`, `no_certificate`, `certificate_expired`,
`certificate_not_yet_valid`, `certificate_untrusted`, `certificate_invalid`,
`locked`, `locks_unavailable`, `too_many_sessions`, `membership_changed`),
plus `handshake_timeout`, `access_denied`, `step_up_required` et
`upstream_failed`. Aucune étiquette
ne porte ce qu'un client a tapé : une base inconnue ne crée pas de série.

S'y ajoutent les métriques HTTP de l'API de contrôle.

À surveiller : `pyle_pg_connections_refused_total{reason="upstream_failed"}`
qui monte (une base cible ne répond plus),
`{reason="locks_unavailable"}` (base d'état injoignable : plus personne
n'entre), `pyle_audit_dropped_total`, `pyle_recording_dropped_total` ou
`pyle_recording_unfollowed_total` qui bougent, `pyle_pg_sessions_active`
proche de `max_sessions`.

## Tableau de bord Grafana

[`deploy/grafana/pyle.json`](https://github.com/Plawn/pgate/blob/master/deploy/grafana/pyle.json)
est un tableau de bord bâti sur les métriques ci-dessus, et sur elles seules.
Dans Grafana (10 ou plus) : *Dashboards → New → Import*, charger le fichier,
choisir la source Prometheus (ou VictoriaMetrics). Son identifiant est `pyle` : un nouvel import
remplace le précédent.

Prometheus doit collecter chaque instance, pas le répartiteur — les jauges
sont celles d'une instance, et le tableau les additionne
([`deploy/prometheus/scrape.yml`](https://github.com/Plawn/pgate/blob/master/deploy/prometheus/scrape.yml)) :

```yaml
scrape_configs:
  - job_name: pyle
    metrics_path: /metrics
    static_configs:
      - targets: ["pyled-1:8080", "pyled-2:8080"]
```

Les filtres `Instance` et `Database` viennent des étiquettes `instance` (posée
par Prometheus) et `database`.

| Rangée | Ce qu'on y lit |
|---|---|
| Sessions | sessions en cours par base et par instance, ouvertures par seconde, durée de l'ouverture côté client (TLS, certificat) |
| Refusals | refus par raison, part des connexions refusées |
| Certificates and control API | certificats émis et refusés, requêtes HTTP par statut et par route, 5xx, 429 (limites de débit), 401/403, latence |
| Target databases | connexions à la base cible par issue, leur durée, part des échecs |
| Keycloak follow-up | état du suivi, temps depuis le dernier cycle complet, cycles en échec ; vide si Keycloak n'est pas suivi |
| State store and health | refus `locks_unavailable`, événements d'audit perdus, verrous en vigueur |
| Session recording | segments et débit compressé envoyés vers S3, requêtes perdues et sessions non suivies ; vide sans enregistrement |

Un exemple de règles d'alertes pour VictoriaMetrics (`vmalert`, compatible
Prometheus) est fourni dans
[`deploy/victoriametrics/alerts.yml`](https://github.com/Plawn/pgate/blob/master/deploy/victoriametrics/alerts.yml).

Ce que le tableau ne montre pas, faute de métrique : la durée des sessions,
leurs fins par motif (elles sont dans le [journal d'audit](#la-piste-daudit)),
et l'état de la base d'état autrement que par ses effets.

## Sondes

| Chemin | Répond | À brancher sur |
|---|---|---|
| `/healthz` (et `/health`) | `200` tant que le processus répond | la vivacité : redémarrer si elle échoue |
| `/readyz` | `200` si la base d'état et Keycloak répondent, `503` sinon | la disponibilité : ne plus envoyer de **nouveau** trafic |

```json
{ "status": "unavailable", "checks": { "keycloak": "failed", "store": "ok" } }
```

`store` vaut `disabled` sans base d'état. `keycloak` est une lecture des
clés publiques du realm (JWKS). Un document vide, une page HTML ou un jeu
sans clé de signature déclarée échoue même en HTTP 200. La vérification
cryptographique des jetons reste faite lors de l’authentification.
Pour la base, il faut à la fois une réponse SQL et un état de révocation
suffisamment récent. Les appels simultanés partagent un seul contrôle.
Le résultat est gardé cinq secondes, sauf si l’état de révocation devient
trop ancien entre-temps. L’alerte `PyleDependencyUnavailable` repose sur
les contrôles en échec répétés. Interroger `/readyz` régulièrement sur
chaque instance pour alimenter cette métrique.

Ne **pas** brancher `/readyz` sur ce qui redémarre l'instance. Keycloak en
panne, une instance sert encore tous ceux qui ont un certificat valide ; base
d'état en panne, elle tient les sessions ouvertes. La redémarrer couperait
ces sessions sans rien réparer. De même, derrière un répartiteur TCP, sortir
du lot une instance « pas prête » n'a de sens que si les autres le sont :
une panne de Keycloak les touche toutes à la fois, et les sortir toutes
couperait l'accès de ceux qui pouvaient encore entrer. `/readyz` sert donc
surtout à l'alerte et aux mises à jour progressives (attendre qu'une
nouvelle instance soit prête avant d'arrêter la suivante).

Les sondes et les métriques sont sans authentification. Les réserver au
réseau interne du [déploiement](../deploy/deployment.md#répartiteur).

## File persistante locale et confidentialité

Pour conserver les lots en attente d’envoi à la base d’état, réserver un
répertoire privé et persistant par instance. Sur Unix, lui donner le mode
0700 et le propriétaire du service. Exemple de limite à 256 Mio.

```yaml
pyle:
  audit:
    store: true
    redact_content: true
    spool:
      directory: /var/lib/pyle/outbox
      max_bytes: 268435456
```

Le serveur exige une base d’état configurée et l’usage exclusif du dossier.
Le traitement reste asynchrone. Toutes les secondes, les événements en
mémoire sont regroupés par lots de 500 au plus, synchronisés et renommés
avant envoi. Au redémarrage, les fichiers `.batch` sont repris dans l’ordre.
La migration 0014 ajoute un identifiant unique de livraison par ligne.
Si l’acquittement est perdu, le renvoi du même fichier ne duplique pas
les lignes encore présentes en base. Garder la rétention SQL plus longue
que la plus longue interruption envisagée. Ne pas recopier une ancienne
file après la purge des lignes correspondantes.

Les événements encore en mémoire ou en cours de préparation lors d’un
arrêt brutal peuvent être perdus. Une file pleine conserve les anciens
lots et laisse les événements suivants en attente dans le tampon mémoire,
limité à 20 000 entrées. Un événement plus grand que le quota entier ou
que la taille maximale de lot de 16 Mio est compté comme perdu. Un fichier
invalide bloque la livraison. Préserver le fichier et faire vérifier son
intégrité avant intervention. Prévoir de la marge pour le système de fichiers
et la rotation des journaux. Cette file ne rejoue pas les exports SIEM ni les
segments S3. Pour imposer une écriture avant transfert sur PostgreSQL,
activer séparément l’[audit préalable](strict.md).

| Métrique | Interprétation |
|---|---|
| `pyle_audit_spool_bytes`, `pyle_audit_spool_batches` | Taille et nombre des lots présents localement |
| `pyle_audit_spool_lag_seconds` | Âge du premier événement lors de la tentative d’envoi |
| `pyle_audit_spool_full_total` | Tentatives d’écriture dépassant une limite, y compris les lots ensuite subdivisés |
| `pyle_audit_spool_errors_total` | Échecs locaux ou écriture interrompue détectée au démarrage |
| `pyle_audit_dropped_total` | Événements perdus pour la base d’état |

Avec `redact_content: true`, les nouveaux événements SQL et les commandes
SSH sont masqués à la source. Dans les enregistrements, le masquage couvre
aussi les erreurs SQL, les tags de résultat, le type de terminal et les
entrées et sorties du terminal. Ce choix conserve les durées, comptes,
rôles et destinations. Il empêche le rejeu du contenu. Il ne nettoie pas
les lots ou archives antérieurs, les motifs libres ni les noms d’application.
Les options de file et de masquage sont désactivées par défaut.
