# Runbook

Que faire quand quelque chose casse ou qu'un accès doit être coupé. Chaque
entrée dit ce que voient les utilisateurs, comment confirmer, quoi faire.
Les commandes de verrouillage et de consultation de l'audit exigent les
[droits d'administration](configuration.md#pyleauth--jetons-oidc)
([Révocation](../access/revocation.md), [Administration](../usage/cli-admin.md)) ;
l'architecture est dans [Architecture](../project/architecture.md), le déploiement
dans [Déploiement](deployment.md).

Commencer par `pyle doctor --json` sur le poste concerné. Ajouter `--agent`
pour vérifier aussi le démon local. Pour le support interne, produire un
[rapport de diagnostic](../usage/cli.md#diagnostic) avec
`pyle support-bundle --output diagnostic.json`. Pour reproduire les pannes
sur des services jetables, voir [Capacité et reprise](resilience.md).

| Symptôme | Entrée |
|---|---|
| Un poste, un compte ou un mot de passe est compromis | [Incident de sécurité](#incident-de-sécurité) |
| `pyle login` échoue pour tout le monde, les sessions tiennent | [Keycloak est en panne](#keycloak-est-en-panne) |
| `57P03 pyle cannot check revocations right now` | [La base d'état est en panne](#la-base-détat-est-en-panne) |
| `08004 pyle could not log in to database "…"` | [Authentification auprès de la cible](#une-base-cible-est-en-panne) |
| `08006 pyle could not reach database "…"` | [Une base cible est en panne](#une-base-cible-est-en-panne) |
| Connexions coupées pendant une mise à jour | [Une instance s'arrête](#une-instance-sarrête-ou-disparaît) |
| `/readyz` répond `503` | le champ `checks` dit quoi : [Keycloak](#keycloak-est-en-panne) ou [base d'état](#la-base-détat-est-en-panne) |
| `pyled` ne démarre pas | [Une instance ne démarre pas](#une-instance-ne-démarre-pas) |
| `recording_lost`, `pyle admin replay` répond `503` | [L'archive des enregistrements est en panne](#larchive-des-enregistrements-est-en-panne) |
| `429`, console vide, demande sans réponse, login plus fort demandé | [Autres symptômes](#autres-symptômes) |

## Incident de sécurité

### Un poste ou un compte est compromis

Le [mode de stockage](../usage/cli.md#ce-qui-est-stocké) détermine où se
trouve la clé. Si seule une machine inscrite est perdue, on peut [révoquer
son empreinte](../usage/devices.md#perte-ou-remplacement). En cas de doute
sur le compte ou le jeton de renouvellement, traiter l'identité entière.

1. **Verrouiller l'identité.** Effet en moins d'une seconde sur toutes les
   instances : sessions fermées, certificats refusés, plus de nouveau
   certificat.

   ```sh
   pyle admin lock alice --reason "poste volé, ticket SEC-123"
   ```

   Sans `--ttl`, le verrou tient jusqu'à `unlock`. Si `pyle` ne connaît pas
   ce nom : `pyle admin lock <sub> --sub --reason …` (le `sub` est
   l'identifiant de l'utilisateur dans Keycloak).

2. **Désactiver le compte dans Keycloak** (ou fermer ses sessions et changer
   son mot de passe) : le verrou pyle ne protège que pyle.

3. **Vérifier.**

   ```sh
   pyle admin locks                 # le verrou y figure
   pyle admin sessions              # plus aucune session à ce nom
   ```

4. **Reconstituer ce qui a été fait.**

   ```sh
   pyle admin audit --user alice --since 7d
   pyle admin audit --session <id>        # une session, ses requêtes
   ```

   `cert_issued` (quand, depuis quelle adresse), `pg_session_start` /
   `pg_session_end` (quelle base, quel rôle, quelle adresse, combien de
   temps, combien d'octets), `pg_access_denied` (ce qui a été tenté). Les
   requêtes SQL (`pg_query`) n'y figurent que pour les bases où
   `log_queries` est activé ([Audit et observabilité](../observability/audit.md#journal-des-requêtes)) ;
   pour les autres, les logs de la base cible, où les sessions apparaissent
   sous le rôle partagé — recouper par l'heure et par l'adresse de
   l'instance. Au-delà de la rétention (90 jours), ou sans base d'état : les
   logs `pyle::audit` de toutes les instances.

5. **Rendre l'accès** une fois le poste réinstallé : réactiver le compte,
   `pyle admin unlock alice`, puis `pyle login` sur le nouveau poste.

Si seule une session pose problème (requête qui s'emballe), sans soupçon sur
la personne : `pyle admin sessions kill <id>` la ferme sans verrouiller.

### Quelqu'un doit perdre un accès tout de suite

Le sortir du groupe dans Keycloak suffit si le suivi de Keycloak est actif
([Suivi de Keycloak](../identity/keycloak-sync.md)) : ses sessions sur les bases
concernées sont fermées en moins d'une minute. Sans le suivi, ou sans
attendre : `pyle admin lock`, qui coupe **tous** ses accès, le temps que le
certificat en cours expire.

### Le mot de passe d'un rôle partagé a fui

Il permet d'atteindre la base **sans** pyle, pour qui peut la joindre.

1. Changer le mot de passe sur la base cible
   (`ALTER ROLE app_rw PASSWORD '…'`). Les sessions ouvertes à travers pyle
   continuent. Tant que les mots de passe diffèrent, les nouvelles
   connexions PostgreSQL peuvent échouer avec `08004`.
2. Fermer les connexions qui ne viennent pas des instances :
   `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = 'app_rw' AND client_addr NOT IN (…)`.
3. Mettre à jour le secret à l'endroit où le rôle est défini, sur la
   [base ou l'instance](databases.md#personnaliser-une-base). Avec
   [Infisical ou HTTP/JSON](secrets.md), vérifier la rotation sur une
   nouvelle connexion. Pour un secret statique, redémarrer les instances
   une à une.
4. Vérifier que `pg_hba.conf` n'accepte ces rôles que depuis les instances
   ([Politique d'accès](../access/policy.md#côté-base-cible)) : c'est ce qui rend une telle
   fuite sans conséquence.

### La clé de la CA a fui

Qui a la clé se fabrique un certificat au nom de n'importe qui, dans
n'importe quel groupe. Les verrous n'y peuvent rien. Il faut cesser de croire
cette CA **tout de suite**, sans période de recouvrement : tout le monde
devra refaire `pyle login`.

1. Créer une nouvelle CA ([Déploiement](deployment.md#secrets)).
2. Pointer `ca.cert` / `ca.key` vers elle, **sans** lister l'ancienne dans
   `trusted`, et redémarrer toutes les instances **en même temps** (pas de
   mise à jour progressive : une instance restée sur l'ancienne CA accepte
   encore les faux certificats). Les sessions ouvertes sont fermées par le
   redémarrage.
3. Détruire l'ancienne clé, prévenir les utilisateurs
   (`pyle login`).
4. Chercher dans l'audit (`pyle admin audit --event pg_session_start
   --since …`), depuis la date supposée de la fuite, les
   `pg_session_start` sans `cert_issued` correspondant (même `serial`) : ce
   sont les sessions ouvertes avec un certificat que `pyled` n'a pas émis.

### Le secret `pyle-sync` ou l'URL de la base d'état a fui

- `pyle-sync` : régénérer le secret du client dans Keycloak, mettre à jour
  le secret, redémarrer. Il ne donnait que la lecture des utilisateurs.
- Base d'état : changer le mot de passe du rôle, mettre à jour le secret,
  redémarrer. Puis relire `pyle admin locks` : qui avait l'accès pouvait
  lever des verrous.

## Keycloak est en panne

**Ce que voient les utilisateurs.** `pyle login` échoue
(`cannot reach https://…`), `pyle db ls` aussi dès que le token d'accès a
expiré (5 min). Ceux qui ont un certificat valide **continuent** de se
connecter et leurs sessions tiennent, jusqu'à l'expiration du certificat
(8 h au plus après leur dernier login).

**Confirmer.** Logs : `cannot follow Keycloak: …` ; métrique
`pyle_directory_sync_up` à `0` ; `/readyz` en `503` avec
`"keycloak": "failed"` ; `curl https://<keycloak>/realms/<realm>`.

**Ce qui est dégradé sans bruit.** La révocation automatique est suspendue :
un compte désactivé ou sorti d'un groupe pendant la panne garde ses accès
(Keycloak étant en panne, ce changement est peu probable, mais il peut avoir
été fait juste avant).

**Quoi faire.**

- Rétablir Keycloak. `pyled` reprend seul (`Keycloak is followed again`),
  sans redémarrage, et applique ce qui a changé entre-temps.
- Un accès à couper pendant la panne : `pyle admin lock` fonctionne **si
  l'administrateur a encore un token** (5 min) — sinon l'API ne peut pas
  l'authentifier. En dernier recours, écrire le verrou dans la base d'état
  n'est pas prévu ; couper l'accès à la source : `ALTER ROLE … NOLOGIN` ou
  `pg_terminate_backend` sur la base cible, ou arrêter `pyled`.
- Si la panne dure plus que la vie des certificats, plus personne n'entre :
  c'est le comportement voulu, il n'y a pas de contournement.

## La base d'état est en panne

**Ce que voient les utilisateurs.** Pendant 15 s (`max_staleness_secs`),
rien. Ensuite : nouvelles connexions refusées par
`FATAL 57P03 pyle cannot check revocations right now, try again later`,
`pyle login` et l'API en `503`. Les sessions déjà ouvertes continuent.

**Confirmer.** Logs : `state store unreachable: new connections and
certificates …`, puis `state store reachable again` au retour ; `/readyz`
en `503` avec `"store": "failed"`. Les événements d'audit attendent en
mémoire et sont écrits au retour ([Audit et observabilité](../observability/audit.md)).

**Quoi faire.**

- Rétablir la base d'état (bascule sur le réplica). Le retour est
  automatique, sans redémarrer `pyled`.
- **Ne pas redémarrer les instances pendant la panne** : au démarrage
  `pyled` a besoin de la base d'état, il ne reviendrait pas — et ses
  sessions ouvertes seraient perdues.
- Pendant la panne, aucun verrou ne peut être posé. Pour couper un accès :
  la base cible (`pg_terminate_backend`), ou l'arrêt de `pyled`.
- Si la base d'état est **perdue** (restauration d'une sauvegarde, base
  vide) : les verrous posés depuis la sauvegarde ont disparu. Les reposer à
  partir de l'audit (`identity_locked` sans `identity_unlocked`). Les
  sessions se redéclarent seules.

Passer `PYLE_STORE_URL` à vide pour « continuer sans » n'est pas un
contournement en production : chaque instance aurait ses propres verrous,
perdus au redémarrage.

## Une base cible est en panne

**Ce que voient les utilisateurs.** Sur cette base seulement :
`FATAL 08006 pyle could not reach database "app"` à la connexion ; les
sessions ouvertes sont coupées (connexion perdue). Les autres bases ne sont
pas touchées.

**Confirmer.** Audit : `pg_upstream_failed` avec la base et la cause
(injoignable, TLS, authentification, délai). Depuis une instance, la cible
doit répondre sur `host:port` avec un certificat que `tls_ca` vérifie.

**Causes à distinguer.**

| Cause dans `pg_upstream_failed` | Quoi faire |
|---|---|
| connexion refusée, délai dépassé | la base, le réseau ou un pare-feu entre les instances et elle |
| certificat invalide | vérifier la chaîne avec `tls_ca` et le nom attendu (`tls_server_name` ou `host`) |
| authentification refusée | le mot de passe du rôle partagé a changé sur la cible sans le secret (ou l'inverse), ou `pg_hba.conf` n'accepte pas l'instance |
| `rds-iam: no AWS credentials`, `PAM authentication failed` | base en `auth: rds-iam` : identité AWS de l'instance ou politique IAM, voir [Jeton IAM vers Amazon RDS et Aurora](../connections/upstream-rds-iam.md#quand-ça-ne-marche-pas) |
| `too many connections` côté cible | chaque session pyle est une connexion sur la cible : relever `max_connections` ou la limite du rôle, ou baisser `max_sessions` |

Rien à redémarrer côté `pyled` quand la cible revient : chaque connexion
est une nouvelle tentative.

## L'archive des enregistrements est en panne

Symptômes : `pyle_recording_dropped_total{reason="archive"}` monte,
événements `recording_lost` avec `detail`, `pyle admin replay` répond `503`.

Les sessions continuent : l'enregistrement ne retient jamais le relais. Ce
qui est exécuté pendant la panne sur une base enregistrée ne l'est pas, sauf
ce qui tient dans un segment réessayé (5 s). Le champ `detail` dit quoi :

- `cannot be reached` : réseau, DNS, ou plus d'identifiants AWS (rôle de la
  tâche retiré, jeton expiré) ;
- `answered 403` : la politique IAM ne donne plus `s3:PutObject` ou
  `s3:PutObjectRetention` ;
- `answered 400 … ObjectLockConfiguration` : le bucket n'a pas Object Lock ;
  il faut un bucket créé avec, ou `object_lock: bucket-default`.

Si l'enregistrement est une obligation et non un confort, fermer l'accès
aux bases concernées le temps de la panne : verrou sur les identités, ou
règle retirée de la politique. Les requêtes passées entre-temps restent
dans la piste d'audit si `log_queries` est actif sur la base.

`reason="queue_full"` n'est pas une panne de l'archive : une session a
exécuté plus vite que son enregistrement ne s'écrit. Si cela dure, relever
`pyle.recording.queue_statements`
([Configuration de référence](configuration.md#pylerecording--enregistrement-des-sessions)).

## Une instance s'arrête ou disparaît

**Arrêt propre** (mise à jour, `SIGTERM`) : les sessions ont
`drain_timeout_secs` (30 s) pour finir, puis reçoivent
`FATAL 57P01 this pyle instance is shutting down` et se reconnectent sur une
autre instance, sans nouveau login. Si des utilisateurs voient des coupures
**sans** ce message, l'orchestrateur tue avant la fin : son délai de grâce
est plus court que `drain_timeout_secs + shutdown_timeout_secs`
([Déploiement](deployment.md#arrêt-et-mise-à-jour)).

**Disparition** (machine perdue, `SIGKILL`, OOM) : ses sessions sont coupées
net ; les clients se reconnectent ailleurs. Ses lignes restent dans
`pyle admin sessions` jusqu'à ce que les autres instances les purgent
(une minute environ). Si elle tenait le bail du suivi de Keycloak, une autre
le reprend en 90 s au plus.

**Toutes les instances sont arrêtées** : plus d'accès. Au retour, les
certificats encore valides fonctionnent ; les verrous sont dans la base
d'état, ils n'ont pas bougé.

## Une instance ne démarre pas

`pyled` s'arrête au démarrage en disant pourquoi ; le message est sur la
sortie standard du conteneur (`docker service logs pyle_pyled`).

| Message | Cause |
|---|---|
| variable ou fichier `${…}` introuvable | une variable obligatoire manque (`PYLE_AUTH_ISSUER`, `PYLE_STORE_URL`) ou un secret n'est pas attaché au service |
| certificat ou clé illisible | le secret n'est pas lisible par l'uid 65532, ou le fichier n'est pas du PEM |
| `cannot migrate the state store` / connexion refusée | la base d'état est injoignable ou le rôle n'a pas le droit de créer ses tables |
| URL Keycloak qui n'est pas en `https` | `allow_insecure_jwks_url` est à `false` en production : l'issuer et l'URL d'admin doivent être en `https` |
| `record_sessions needs pyle.recording.bucket`, `pyle.recording needs the region of the bucket` | une base demande l'enregistrement sans archive, ou l'archive n'a pas de région ([Enregistrement des sessions](../observability/session-recording.md#activer)) |
| adresse déjà utilisée | deux `pyled` sur la même machine et le même port |

Le conteneur démarre mais reste `unhealthy` : `/health` ne répond pas sur le
port attendu — `R2E_SERVER_PORT` a été changé sans que le contrôle de santé
le voie (il lit la même variable), ou le démarrage est plus long que la
période de grâce du contrôle (20 s).

## Autres symptômes

| Symptôme | Cause et remède |
|---|---|
| `429` sur l'API, « too many certificate requests » dans la CLI | une limite de débit est atteinte : attendre `Retry-After`. Si c'est un usage légitime (un script, beaucoup de postes derrière une même adresse), relever le budget ([Limites de débit](../access/rate-limits.md)) |
| `/console/` dit que la console n'a pas été construite | le binaire a été compilé sans `console/dist` : reconstruire l'image, ou `bun run build` dans `console/` avant `cargo build` ([Console web](../observability/console.md)) |
| `/console/` répond `404` | `PYLE_CONSOLE_ENABLED=false`, ou le répartiteur ne publie pas `/console` ([Déploiement](deployment.md#répartiteur)) |
| la console boucle sur le login | le client `pyle-console` manque dans le realm, ou son URI de redirection n'est pas `https://<pyled>/console/*` ([Keycloak](../identity/keycloak.md)) |
| une demande d'accès reste sans réponse | personne n'a été prévenu : le webhook échoue (avertissement dans les logs de `pyled`) ou n'est pas réglé. `pyle admin requests` liste ce qui attend ([Accès temporaire sur demande](../access/access-requests.md)) |
| `your temporary access to this database has expired` | la durée accordée est écoulée, la session a été fermée : refaire une demande |
| `28000 … asks for a stronger authentication` ou `… a more recent authentication` | la base a `require_acr` ou `max_auth_age_secs` : `pyle login --step-up <base>`. Si le realm donne moins que demandé, c'est son flux d'authentification qu'il faut régler ([Authentification renforcée par base](../access/step-up.md)) |
