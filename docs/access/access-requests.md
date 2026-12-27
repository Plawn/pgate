# Accès temporaire sur demande

Un rôle qu'on ne tient pas en permanence peut être demandé pour une durée,
avec une raison ; quelqu'un d'autre approuve, et le rôle est utilisable
jusqu'à l'échéance. C'est la voie pour l'écriture en production, l'astreinte,
l'intervention ponctuelle : personne ne garde un droit dont il ne se sert
qu'une heure par mois, et chaque usage laisse qui a demandé, pourquoi, et qui
a dit oui.

```console
$ pgate db ls
DATABASE  ROLES    ON REQUEST
demo      demo_ro  demo_rw (1h 00m at most)

$ pgate request create --database demo --role demo_rw --ttl 30m --reason "INC-482: corriger les commandes en double"
Request 3f9a1c20 sent: role demo_rw on database demo for 30m.
It waits for an approver; `pgate request ls` shows where it stands.
```

Un approbateur répond :

```console
$ pgate admin requests
ID        USER   DATABASE  ROLE     FOR  STATUS   ASKED   ANSWER  REASON
3f9a1c20  alice  demo      demo_rw  30m  pending  2m ago  -       INC-482: corriger les commandes en double

$ pgate admin approve 3f9a1c20
Request 3f9a1c20 approved: alice holds role demo_rw on database demo for 30m.
```

Et le demandeur se connecte, sans nouveau `pgate login` :

```console
$ pgate db ls
DATABASE  ROLES
demo      demo_ro, demo_rw (29m left)

$ pgate db connect demo --role demo_rw
```

La durée court à partir de l'approbation, pas de la demande.

## Déclarer ce qui peut être demandé

À côté des règles, la politique liste ce qu'un groupe peut demander, qui
répond, et pour combien de temps au plus :

```yaml
pgate:
  policy:
    rules:
      - { group: db-app-read, database: demo, roles: [demo_ro] }
    requestable:
      - group: db-app-read          # qui peut demander
        database: demo
        roles: [demo_rw]            # quoi
        approvers: [db-app-leads]   # qui répond : des groupes
        max_ttl_secs: 3600          # durée la plus longue d'une demande
```

`requestable` s'écrit dans la configuration ou dans le fichier de politique
(`pgate.policy.file`, relu sur `SIGHUP`), comme `rules`
([Politique d'accès](policy.md#écrire-la-politique)). Les mêmes vérifications
s'appliquent au chargement, plus deux : une règle sans approbateur est
refusée, et `max_ttl_secs` ne peut pas être nul. Un couple (groupe, base) n'a
qu'une règle `requestable`.

Avec plusieurs groupes qui permettent de demander le même rôle, la durée la
plus longue l'emporte, et les approbateurs de chacune des règles qui
couvrent la durée demandée peuvent répondre.

## Qui répond

- Un membre d'un groupe `approvers` de la règle, **jamais le demandeur** :
  être soi-même approbateur ne permet pas de s'approuver (`403`,
  `nobody answers their own request`).
- Le rôle `pgate-admin` **ne suffit pas** à approuver : un administrateur de
  pgate voit toutes les demandes (`pgate admin requests`), il n'y répond que
  s'il est aussi dans un groupe `approvers`. Administrer pgate et décider
  qui écrit dans une base sont deux responsabilités.
- Les groupes sont ceux du jeton de l'appelant, donc de Keycloak à
  l'instant, comme pour `GET /api/v1/databases`.

`pgate admin requests` montre à un approbateur les demandes en attente
auxquelles il peut répondre ; `--all` y ajoute celles qui ont déjà reçu une
réponse, et, pour un administrateur, celles de tout le monde.

```sh
pgate admin deny 3f9a1c20 --reason "passer par la migration prévue jeudi"
```

La raison d'un refus est facultative ; le demandeur la lit dans
`pgate request ls`.

## Ce que vaut un accès approuvé

Il est vérifié à la connexion comme une règle de la politique : même
décision, même message de refus, même `pgate db ls`. Trois choses le
distinguent d'une règle :

- **Il a une fin.** À l'échéance, les sessions ouvertes grâce à lui sont
  fermées, sur toutes les instances :

  ```text
  FATAL 57P01: your temporary access to this database has expired
  HINT:  `pgate request create` asks for a new one.
  ```

  Chaque session porte sa propre échéance : rien ne dépend d'un cycle ni de
  la base d'état à cet instant. Une session ne dépasse pas non plus son
  certificat, comme toujours.
- **Il tient à la règle qui l'a permis.** Si le demandeur quitte le groupe,
  ou si la règle `requestable` quitte la politique, l'accès ne s'ouvre
  plus : ce n'est pas un droit acquis jusqu'à l'échéance.
- **Une règle l'emporte sur lui.** Si une règle donne entre-temps le même
  rôle, c'est elle qui compte : la session ouverte ensuite n'a pas
  d'échéance propre.

Un rôle déjà tenu par une règle ne se demande pas (`409`). Un rôle tenu
pour un temps n'est plus listé « sur demande » par `pgate db ls`, mais peut
être redemandé avant sa fin : c'est la prolongation. La
nouvelle approbation vaut pour les connexions suivantes ; une session déjà
ouverte se ferme à l'échéance de l'accès qui l'a ouverte, et se rouvre.

Un verrou ([Révocation](revocation.md)) passe avant tout : une identité
verrouillée ne demande rien et ne se connecte pas, accès approuvé ou non.

## Être prévenu d'une demande

```yaml
pgate:
  access_requests:
    webhook_url: ${PGATE_ACCESS_WEBHOOK_URL:}
    webhook_timeout_secs: 5
```

Avec une adresse, chaque nouvelle demande y est postée en JSON, sous la
forme qu'attend un webhook entrant de Slack (et de Mattermost) :

```json
{"text": "pgate: alice asks for role \"demo_rw\" on database \"demo\" for 30m: INC-482: …\nAnswer with `pgate admin approve 3f9a1c20` or `pgate admin deny 3f9a1c20`."}
```

L'envoi ne retient pas la demande : elle existe que le message soit parti ou
non, un échec n'est qu'une ligne de log (sans l'adresse, qui est le secret
du webhook). Seule la création est annoncée, pas la réponse.

## Approbations interactives Slack et Microsoft Teams

Pour répondre directement depuis un message Slack (Block Kit) ou une carte
Microsoft Teams (Adaptive Card via bot / Power Automate) :

```yaml
pgate:
  access_requests:
    webhook_url: "${PGATE_ACCESS_WEBHOOK_URL}"
    webhook_format: slack_blocks # generic | slack_blocks | teams_adaptive_card
    slack_signing_secret: "${PGATE_SLACK_SIGNING_SECRET}"
    teams_webhook_secret: "${PGATE_TEAMS_WEBHOOK_SECRET}"
```

- **Callback Slack** (`POST /api/v1/integrations/slack/actions`) : vérifie
  `X-Slack-Signature` (`v0=<HMAC-SHA256>`) et `X-Slack-Request-Timestamp`
  (fenêtre anti-rejeu de 5 minutes).
- **Callback Teams** (`POST /api/v1/integrations/teams/actions`) : vérifie
  `X-Pgate-Signature: sha256=<hex>` ou `Authorization: Bearer <secret>`.
- **Identité immuable de l'approbateur** : `pgated` ne fait jamais confiance
  au nom ou à l'adresse email portés par le webhook. L'approbateur est résolu
  strictement via la table `pgate_external_identities` (couple `(team.id,
  user.id)` pour Slack, `(tenant_id, aad_object_id)` pour Teams), gérée par
  l'API d'administration :

  ```sh
  POST   /api/v1/admin/external-identities   # {"provider":"slack","tenant_id":"T…","external_user_id":"U…","sub":"…"}
  GET    /api/v1/admin/external-identities
  DELETE /api/v1/admin/external-identities/{provider}/{tenant_id}/{external_user_id}
  ```

- **Contrôles identiques à l'API REST** : les verrous (`ensure_unlocked`), les
  retraits de groupes, les groupes d'approbateurs et l'interdiction
  d'auto-approbation s'appliquent exactement comme sur `POST
  /api/v1/admin/requests/{id}/approve`.

## Audit

| Événement | Quand | Champs propres |
|---|---|---|
| `access_requested` | une demande est créée | `request`, `role`, `reason`, `ttl_secs` |
| `access_approved` | elle est approuvée | `request`, `role`, `author`, `expires_at` |
| `access_denied` | elle est refusée | `request`, `role`, `author` |
| `access_expired` | l'accès arrive à son terme | `request`, `role`, `expires_at` |

`sub` et `username` sont ceux du demandeur, `author` celui qui a répondu.
`access_expired` est émis une fois pour tout le déploiement, par l'instance
qui constate l'échéance (au plus `pgate.store.resync_secs` après). La
session ouverte par un accès temporaire se termine par `pg_session_end` avec
`reason: access_expired`.

```sh
pgate admin audit --event access_approved --since 7d
```

## API

| Route | Qui | Rôle |
|---|---|---|
| `POST /api/v1/requests` | tout utilisateur | Crée une demande : `{ "database", "role", "reason", "ttl_secs" }`. Rend la demande. |
| `GET /api/v1/requests` | tout utilisateur | Ses demandes, les plus récentes d'abord (200 au plus, comme la liste suivante). |
| `GET /api/v1/admin/requests` | approbateur ou administrateur | Demandes en attente auxquelles l'appelant peut répondre ; `?all=true` : toutes. |
| `POST /api/v1/admin/requests/{id}/approve` | approbateur | Approuve. Corps `{}`. |
| `POST /api/v1/admin/requests/{id}/deny` | approbateur | Refuse. Corps `{ "reason": "…" }`, facultatif. |

Une demande :

```json
{
  "id": "3f9a1c20", "sub": "6f1c…", "username": "alice",
  "database": "demo", "role": "demo_rw", "groups": ["db-app-read"],
  "reason": "INC-482: corriger les commandes en double",
  "ttl_secs": 1800, "requested_at": 1796300000,
  "status": "approved", "decided_by": "bob", "decided_at": 1796300120, "expires_at": 1796301920
}
```

`status` vaut `pending`, `approved`, `denied` ou `expired` ; `decided_by` et
`decided_at` n'existent qu'après une réponse, `expires_at` après une
approbation, `note` avec un refus motivé.

| Code | Cas |
|---|---|
| `400` | corps invalide : raison vide ou de plus de 500 caractères, `ttl_secs` nul, nom vide ; durée au-delà de `max_ttl_secs` |
| `403` | rôle qui ne peut pas être demandé (une seule réponse, que la base ou le rôle existe ou non) ; répondre à sa propre demande ; identité verrouillée ; lire les demandes des autres sans être administrateur ni approbateur (`this needs the pgate administrator role, or to be an approver`, vérifié avant le `501`) |
| `404` | demande inconnue |
| `409` | rôle déjà tenu par une règle ; demande déjà en attente pour ce rôle ; demande qui a déjà reçu sa réponse |
| `501` | pas de base d'état : la fonction est désactivée |
| `503` | base d'état injoignable : rien n'a été décidé, réessayer |

`GET /api/v1/databases` porte, par base, `temporary` (rôles tenus pour un
temps, avec `expires_at`) et `requestable` (rôles qui peuvent être demandés,
avec `max_ttl_secs`) : voir [API de contrôle](../reference/api.md#get-apiv1databases).

## Sans base d'état

Une demande attend une réponse qui vient d'une autre personne, souvent sur
une autre instance : il lui faut la base d'état (`pgate.store.url`). Sans
elle la fonction est désactivée, et le dit :

- les routes répondent `501` : `access requests are disabled: pgated runs
  without a state store (pgate.store.url)`, que la CLI affiche tel quel ;
- `pgate db ls` montre toujours ce que la politique permettrait de
  demander : c'est la demande qui est refusée, avec la raison ;
- au démarrage, une politique qui contient `requestable` produit un
  avertissement, pas un refus de démarrer.

Avec une base d'état qui tombe en cours de route : les accès déjà approuvés
restent connus de chaque instance jusqu'à leur échéance, qui est comparée à
l'horloge à chaque connexion, de sorte qu'aucun accès expiré ne s'ouvre ;
une approbation donnée pendant la panne est impossible (`503`). Le reste
suit [Révocation](revocation.md#si-la-base-détat-tombe).

## Limites connues

- Un seul approbateur suffit ; pas de quorum, pas d'approbation à plusieurs
  niveaux.
- Un accès approuvé ne se retire pas avant son terme autrement que par un
  verrou sur l'identité, ou en retirant la règle `requestable` de la
  politique.
- Une demande sans réponse reste en attente jusqu'à sa suppression, 90 jours
  plus tard ; rien ne relance les approbateurs.
- Les demandes sont conservées 90 jours après leur dernier état, les listes limitées aux 200 plus
  récentes ; la piste d'audit garde le reste selon sa propre rétention.
- Une approbation atteint les autres instances par notification, et au plus
  tard au cycle suivant (`pgate.store.resync_secs`, 3 s).
- Le webhook annonce en anglais, d'un seul format.
