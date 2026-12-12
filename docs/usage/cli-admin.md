# Administration avec `pgate admin`

`pgate admin lock / unlock / locks / sessions` verrouillent une identité et
ferment des sessions ; réservé au rôle `pgate-admin`. Voir
[Révocation](../access/revocation.md).

| Commande | Effet |
|---|---|
| `pgate admin lock <nom> --reason "…" [--ttl 8h] [--sub]` | verrouille ; `--reason` est obligatoire, `--ttl` (`30m`, `8h`, `7d`) lève le verrou tout seul, `--sub` dit que `<nom>` est un identifiant Keycloak, pour quelqu'un que pgate n'a jamais vu |
| `pgate admin unlock <nom ou sub>` | lève le verrou |
| `pgate admin devices` | inventaire des [appareils](devices.md) |
| `pgate admin devices approve <id> [--reason "…"]` | approuve une inscription après vérification |
| `pgate admin devices revoke <id> --reason "…"` | révoque définitivement l’empreinte et ferme ses sessions |
| `pgate admin locks` | les verrous en vigueur |
| `pgate admin sessions` | les sessions ouvertes, toutes instances confondues |
| `pgate admin sessions kill <id>` | ferme une session |

`pgate admin requests / approve <id> / deny <id> [--reason …]` répondent aux
demandes d'accès temporaire ; il faut être d'un groupe approbateur, le rôle
`pgate-admin` seul ne fait que les lister (`--all` : celles déjà traitées
aussi). `approve` et `deny` écrivent une phrase, avec ou sans `--json`. Voir
[Accès temporaire sur demande](../access/access-requests.md#qui-répond).

`pgate admin audit` lit la piste d'audit : qui s'est connecté à quoi, sous
quel rôle, quand.

```sh
pgate admin audit --user alice --since 24h
pgate admin audit --session <id> --json
```

Filtres `--user`, `--sub`, `--event`, `--database`, `--session`, `--since`
(`30m`, `8h`, `7d`) et `--limit` (100 par défaut, 1000 au plus, les plus
récents d'abord). Le filtre `application` de l'API et de la console n'a pas
d'option ici. `--json` écrit un seul document, et non plus une ligne JSON par
événement ([Sorties JSON](cli-json.md#pgate-admin-audit)). Voir
[Audit et observabilité](../observability/audit.md).

`pgate admin replay --session <id>` relit ce qu'une session enregistrée a
exécuté, dans l'ordre, avec la durée et le résultat de chaque requête ;
`--json` donne une ligne JSON par ligne d'enregistrement. Voir
[Enregistrement des sessions](../observability/session-recording.md#relire).
