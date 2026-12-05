# Être prévenu par l'annuaire (webhook)

[Suivi de Keycloak](keycloak-sync.md) décrit `pgated` qui *interroge*
Keycloak. L'autre sens existe : ce qui sait qu'un utilisateur a changé le
*dit* à `pgated`, qui l'applique aussitôt. C'est la voie pour un annuaire qui
n'est pas Keycloak (un pont SCIM, un script de départ des RH, l'écouteur
d'événements d'un autre fournisseur d'identité), et un moyen de ne pas
attendre le prochain cycle quand Keycloak est suivi.

Les deux voies aboutissent au même code : un état d'utilisateur
(`UserState` : activé avec ses groupes, désactivé, supprimé) appliqué par
`Enforcer` (`crates/pgate-proxy/src/directory_sync`). Les effets, les
événements d'audit et l'auteur des verrous (`directory-sync`) sont ceux de
[Suivi de Keycloak](keycloak-sync.md).

## La requête

```sh
curl -X POST https://pgate.example.com/api/v1/sync/users \
  -H "Authorization: Bearer $PGATE_SYNC_WEBHOOK_SECRET" \
  -H 'Content-Type: application/json' \
  -d '{"sub": "6f1c…", "state": "disabled"}'
```

| Champ | Valeur |
|---|---|
| `sub` | l'identifiant de l'utilisateur, tel que le porte la revendication `sub` de ses jetons |
| `state` | `enabled`, `disabled` ou `deleted` |
| `groups` | avec `enabled` seulement : **tous** les groupes de l'utilisateur, sous les noms que portent les certificats (ceux de la revendication `groups`). Omis : les groupes ne sont pas l'affaire de l'appelant, aucun n'est retiré |

| `state` | Effet |
|---|---|
| `disabled`, `deleted` | identité verrouillée pour la durée d'un certificat (`reason` : `disabled in the directory` / `deleted from the directory`), sessions fermées |
| `enabled` | le verrou posé par la synchronisation est levé (jamais celui d'un administrateur) ; avec `groups`, les groupes de ses certificats qui n'y sont plus sont retirés et les sessions qui tenaient par eux fermées |

`groups: []` veut dire « dans aucun groupe » : tout est retiré. Un appelant
qui ne connaît pas les groupes omet le champ.

Réponse `200` :

```json
{"known": true, "locked": true, "unlocked": false, "groups_withdrawn": false, "sessions_closed": 1}
```

`locked`, `unlocked` et `groups_withdrawn` disent ce que cet appel a
changé : un compte déjà verrouillé rend `locked: false`. `known: false` : l'identité n'a ni certificat en cours, ni session, ni verrou
de la synchronisation ; il n'y avait rien à appliquer, et rien n'est noté
pour plus tard (un compte désactivé n'obtiendra pas de jeton de son
fournisseur d'identité). `sessions_closed` compte les sessions de l'instance
qui a reçu l'appel ; les autres ferment les leurs en quelques secondes, comme
pour tout verrou.

| Code | Cas |
|---|---|
| `401` | secret absent ou faux (`the directory webhook needs its secret as a bearer token`) ; compte dans la limite des échecs d'authentification ([Limites de débit](../access/rate-limits.md)) |
| `404` | `pgate.sync_webhook.secret` n'est pas défini : la route n'existe pas |
| `422` | corps illisible : `sub` vide, `state` inconnu, nom de groupe vide. Le corps est lu avant le secret : un corps illisible répond `422` même sans secret |
| `503` | base d'état injoignable : rien n'a été décidé, rappeler |

## Configuration

```yaml
pgate:
  sync_webhook:
    secret: ${PGATE_SYNC_WEBHOOK_SECRET:}
```

Le secret est un jeton porteur propre à l'appelant, pas un jeton
d'utilisateur : même celui d'un administrateur est refusé. Qui le détient
peut verrouiller et déverrouiller par les verrous de la synchronisation, et
retirer des groupes ; il ne lit rien et ne touche pas aux verrous des
administrateurs. À générer long (`openssl rand -hex 32`), à poser comme un
secret monté, et à n'exposer la route qu'à l'appelant quand le réseau le
permet.

## Avec le suivi de Keycloak

Les deux peuvent tourner ensemble : le webhook donne l'immédiat, le cycle
rattrape ce qui n'a pas été dit. En cas de désaccord, le cycle suivant
l'emporte : un compte que le webhook dit désactivé et que Keycloak dit actif
est déverrouillé au plus `interval_secs` plus tard.

## Limites connues

- Pas de rejeu : un appel perdu (`pgated` arrêté, réseau) n'est pas rattrapé
  sans cycle d'interrogation. Sans Keycloak suivi, l'appelant doit réessayer
  jusqu'au `200`.
- Le secret est partagé par tous les appelants et n'a pas de rotation
  double : le changer coupe l'ancien au redémarrage.
- Un état, pas un événement : l'appelant envoie ce que l'utilisateur *est*.
  Deux appels dans le désordre laissent le dernier arrivé.
