# Limites de débit

L'API de contrôle borne ce qu'une identité ou une adresse peut lui demander.
Le port PostgreSQL n'a pas de limite de débit : il a une limite de sessions
et de poignées de main ([Configuration de référence](../deploy/configuration.md#pgatelistener--port-postgresql)).

## Les trois budgets

Chacun vaut `max` par fenêtre de `window_secs` secondes. Une fois dépensé,
la réponse est `429` avec l'en-tête `Retry-After`.

| Réglage | Compté par | Sur | Défaut |
|---|---|---|---|
| `pgate.api.cert_rate_limit` | identité (`sub`) | `POST /api/v1/certs` | 10 / 60 s |
| `pgate.api.rate_limit` | identité (`sub`) | `/api/v1/admin/*`, `GET /api/v1/databases` et `/api/v1/requests` | 300 / 60 s |
| `pgate.api.auth_failure_rate_limit` | adresse du client | tous les `401` sur `/api/` : jetons refusés, secret du webhook de l'annuaire | 30 / 60 s |

`max: 0` désactive un budget ; `window_secs: 0` avec un `max` non nul est
refusé au démarrage.

```yaml
pgate:
  api:
    cert_rate_limit:         { max: 10,  window_secs: 60 }
    rate_limit:              { max: 300, window_secs: 60 }
    auth_failure_rate_limit: { max: 30,  window_secs: 60 }
```

## Jetons refusés

Une adresse qui a dépensé son budget de jetons refusés reçoit `429` sur tout
`/api/` jusqu'à la fin de sa fenêtre, même avec un bon jeton : ses jetons ne
sont plus examinés.

L'adresse est celle de la connexion, ou la première de `X-Forwarded-For` si
`pgate.api.trust_forwarded_for` est activé. Derrière un répartiteur, il faut
l'activer : sans cela tous les clients partagent l'adresse du répartiteur, et
un seul client bruyant bloque les autres. Ne l'activer que si l'API n'est
joignable que par ce répartiteur : l'en-tête serait sinon falsifiable.

## Plusieurs instances

Avec une base d'état, les fenêtres y sont comptées (table
`pgate_rate_limits`) : la limite vaut pour
l'ensemble des instances. Sans base d'état, ou tant qu'elle est injoignable,
chaque instance compte en mémoire.

Une instance apprend qu'une adresse est bloquée en comptant un de ses échecs :
avec *n* instances, une adresse obtient au plus `max` + *n* refus par fenêtre.

## Audit

| Événement | Quand |
|---|---|
| `cert_rate_limited` | une identité dépasse son budget de certificats (`sub`, `retry_after_secs`) |
| `api_rate_limited` | une identité dépasse son budget de requêtes (`sub`, `retry_after_secs`) |
| `auth_rate_limited` | une adresse présente trop de jetons refusés |

Les champs sont décrits dans [Audit et observabilité](../observability/audit.md#la-piste-daudit).
