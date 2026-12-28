# Révocation : verrous et sessions

Un certificat pyle vit quelques heures. Quand il faut couper un accès avant
(départ, poste volé, compte compromis), un administrateur **verrouille
l'identité** : plus de certificat, plus de nouvelle connexion, et les sessions
ouvertes sont fermées — sur toutes les instances, en quelques secondes.

Le cas courant n'a pas besoin d'un administrateur : `pyled` suit Keycloak, et
verrouille de lui-même un compte désactivé ou supprimé, ou retire un groupe
quitté ; voir [Suivi de Keycloak](../identity/keycloak-sync.md).

## Commandes

Réservées au rôle `pyle-admin` (rôle du client `pyle-api`, voir
[Keycloak](../identity/keycloak.md)) ; les autres reçoivent `403`.

```console
$ pyle admin lock alice --reason "poste volé" --ttl 8h
alice is locked for 8h 00m: no certificate, no new session.
1 open session closed.

$ pyle admin locks
USER   ID                                    LOCKED  EXPIRES    BY     REASON
alice  bf0dd32e-2d4a-42f1-966a-ca8cbf8b1000  2m ago  in 7h 57m  carol  poste volé

$ pyle admin unlock alice
alice is unlocked.

$ pyle admin sessions
SESSION       USER  DATABASE  ROLE     CLIENT          OPENED  CERT EXPIRES  INSTANCE
75e5d16c77a9  bob   demo      demo_ro  10.0.0.7:58847  3m ago  in 7h 41m     414b708d

$ pyle admin sessions kill 75e5d16c77a9
Session 75e5d16c77a9 closed (bob on demo as demo_ro).
```

- `--reason` est obligatoire : il est montré à l'utilisateur et gardé dans
  l'audit.
- `--ttl` (`30m`, `8h`, `7d`…) lève le verrou tout seul ; sans lui il tient
  jusqu'à `unlock`.
- Le verrou porte sur le `sub` Keycloak, pas sur un certificat : il couvre
  tous les certificats de la personne, présents et à venir. `pyle` connaît le
  `sub` d'un nom d'utilisateur dès que celui-ci a obtenu un certificat ; pour
  quelqu'un qu'il n'a jamais vu, `pyle admin lock <sub> --sub --reason …`.
- Un administrateur verrouillé perd aussi les routes d'administration : il ne
  peut ni lever son verrou ni en poser un autre.
- `sessions kill` ferme une session sans verrouiller : l'utilisateur peut se
  reconnecter.

## Ce que voit l'utilisateur

| Moment | Erreur |
|---|---|
| Session ouverte, identité verrouillée | `FATAL 57P01 your access was revoked by an administrator`, `DETAIL: Reason: …` |
| Session fermée par `sessions kill` | `FATAL 57P01 this session was closed by an administrator` |
| Session ouverte, sorti du groupe qui la permettait | `FATAL 57P01 your access to this database was withdrawn`, `DETAIL: You are no longer a member of: …` ([Suivi de Keycloak](../identity/keycloak-sync.md)) |
| Certificat arrivé à expiration en cours de session | `FATAL 57P01 your pyle certificate has expired`, avec l'indice `pyle login` |
| Nouvelle connexion, identité verrouillée | `FATAL 28000 this identity is locked`, `DETAIL: Reason: …` |
| `pyle login`, `pyle db ls` | `403 this identity is locked: <raison>` |
| Base d'état injoignable depuis trop longtemps | `FATAL 57P03 pyle cannot check revocations right now, try again later` (API : `503`) |

`57P01` est le code de `pg_terminate_backend` : les clients et les pools le
traitent comme une fin de session venue du serveur. Le message est écrit avant
la fermeture « quand c'est possible » : si le client est au milieu d'un envoi
ou ne lit plus, il ne voit qu'une connexion coupée. La requête en cours sur la
base cible est abandonnée avec la connexion (la transaction est annulée par
PostgreSQL).

Une session ne survit jamais à son certificat : un minuteur aligné sur son
`not_after` la ferme, même si rien d'autre ne se passe.

## Fonctionnement

- Chaque instance tient le registre de ses sessions (identité, base, rôle,
  adresse, expiration) et une copie des verrous en mémoire : la question « cette
  identité est-elle verrouillée ? » ne coûte aucun aller-retour réseau.
- La vérité est dans la **base d'état** PostgreSQL (`pyle.store.url`), dont
  le schéma est migré au démarrage (`crates/pyle-proxy/migrations/`) :
  `pgate_locks`, `pgate_identities` (nom → `sub`, certificats en cours),
  `pgate_sessions`, `pgate_withdrawals` (groupes retirés) et `pgate_leases`.
  La même base porte `pgate_audit` ([Audit et observabilité](../observability/audit.md)),
  `pgate_rate_limits` ([Limites de débit](rate-limits.md)) et
  `pgate_access_requests` ([Accès temporaire sur demande](access-requests.md)).
- Un verrou écrit par une instance est annoncé par `NOTIFY` ; les autres le
  reçoivent sur `LISTEN`, relisent les verrous et ferment les sessions
  concernées. En pratique : moins d'une seconde.
- En plus, chaque instance relit tout toutes les `resync_secs` (3 s) : une
  notification perdue ou une connexion `LISTEN` tombée retarde une révocation
  de quelques secondes, elle ne la perd pas. C'est ce qui borne le délai à
  moins de 5 s.
- `sessions kill` ferme la session sur place si l'instance qui reçoit l'appel
  la tient, sinon persiste la demande dans `pgate_session_kills` et réveille
  l'instance propriétaire par `NOTIFY` (la resynchronisation périodique
  rattrape toute notification manquée).
- Les verrous survivent aux redémarrages : une instance les lit **avant** de
  servir quoi que ce soit, et refuse de démarrer si la base d'état configurée
  ne répond pas. Les verrous expirés sont ignorés tout de suite et purgés au
  fil des resynchronisations ; les sessions d'une instance disparue aussi
  (ligne non rafraîchie depuis 60 s).

### Si la base d'état tombe

`pyled` **échoue fermé**. Tant que sa copie des verrous a moins de
`max_staleness_secs` (15 s), il continue sur cette copie. Au-delà il ne peut
plus affirmer qu'une identité n'a pas été verrouillée ailleurs : les nouvelles
connexions (`57P03`) et les certificats (`503`) sont refusés jusqu'au retour de
la base. Les sessions déjà ouvertes continuent — elles ont été autorisées par
une copie fraîche et restent bornées par leur certificat. Le retour est
automatique, sans redémarrage.

La base d'état est donc une dépendance de disponibilité du plan de connexion :
à déployer en conséquence (réplica, bascule).

### Sans base d'état

`PYLE_STORE_URL` vide : verrous et sessions restent dans la mémoire du
processus. Tout fonctionne sur **une** instance, mais les verrous sont perdus
au redémarrage et rien ne se propage — à réserver au développement et aux
tests. `pyled` le signale au démarrage.

## API

Toutes sous `/api/v1/admin`, avec `Authorization: Bearer <access token>` d'un
administrateur.

| Route | Corps / réponse |
|---|---|
| `GET /locks` | `{ "locks": [ { "sub", "username", "reason", "author", "created_at", "expires_at" } ] }` |
| `POST /locks` | `{ "user" \| "sub", "reason", "ttl_secs"? }` → `{ "lock": {…}, "sessions_closed": n }` (sessions fermées sur l'instance qui répond). `404` si le nom n'a jamais été vu. |
| `DELETE /locks/{user}` | nom d'utilisateur ou `sub` → le verrou retiré ; `404` s'il n'y en a pas. |
| `GET /sessions` | `{ "sessions": [ { "id", "sub", "username", "database", "role", "client_addr", "started_at", "expires_at", "instance", "application_name"? } ] }`, toutes instances confondues ; `application_name` est ce que le client dit être, absent s'il ne dit rien ([Audit et observabilité](../observability/audit.md#la-piste-daudit)) |
| `DELETE /sessions/{id}` | la session fermée ; `404` si aucune instance ne la tient. |

Les dates sont des secondes Unix. Verrouiller une identité déjà verrouillée
remplace le verrou (raison, auteur, échéance).

| Code | Cas |
|---|---|
| `400` | `POST /locks` : `a reason is required`, `the reason is limited to 500 characters`, ``give either `user` or `sub` `` (aucun des deux, ou les deux), `ttl_secs must be greater than 0` |
| `403` | le jeton n'est pas celui d'un administrateur : `this needs the pyle administrator role` |
| `404` | nom jamais vu, verrou ou session absents |
| `409` | plusieurs identités partagent ce nom d'utilisateur : nommer le `sub` explicitement |
| `503` | base d'état injoignable : `the state store is unreachable, try again later` ; rien n'a été écrit |

## Audit

Sur la cible de log `pyle::audit` :

| Événement | Champs |
|---|---|
| `identity_locked` | `sub`, `username`, `reason`, `author`, `expires_at` ; `sessions_closed` quand un administrateur le pose |
| `identity_unlocked` | `sub`, `username`, `author` |
| `session_kill_requested` | `session`, `sub`, `username`, `database`, `role`, `target_instance`, `local`, `author` (demande acceptée par l'API) |
| `session_killed` | `session`, `sub`, `username`, `database`, `role`, `author` (fermeture effective sur l'instance propriétaire) |
| `session_withdrawn` | une session fermée parce qu'un groupe a été retiré ([Suivi de Keycloak](../identity/keycloak-sync.md)) |
| `pg_session_end` | `reason` = `revoked`, `killed`, `membership_changed`, `access_expired` ou `certificate_expired` |

Les verrous posés par la synchronisation Keycloak ont
`author = directory-sync`.

## Configuration (`pyle.store`)

`url` (`PYLE_STORE_URL`), `resync_secs`, `max_staleness_secs` et
`connect_timeout_secs` : voir
[Configuration de référence](../deploy/configuration.md#pylestore--base-détat).

## Limites connues

- Le verrou porte sur toute l'identité. Pour cibler un seul accès, révoquer
  [un poste](../usage/devices.md) ou [une délégation par numéro de série](../usage/cli-run.md#consulter-et-révoquer-une-délégation).
  La révocation par numéro de série est réservée aux certificats délégués.
- Le verrou n'agit pas sur Keycloak : désactiver le compte là-bas reste
  nécessaire pour les autres applications. L'inverse est automatique
  ([Suivi de Keycloak](../identity/keycloak-sync.md)).
- `sessions_closed` ne compte que l'instance qui a répondu ; les autres ferment
  les leurs dans la seconde.
- Verrouiller par nom suppose que le nom n'a pas changé de propriétaire dans
  Keycloak ; en cas de doute, verrouiller par `sub`.
