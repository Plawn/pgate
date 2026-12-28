# Administration avec `pyle admin`

`pyle admin lock / unlock / locks / sessions` verrouillent une identité et
ferment des sessions ; réservé aux [administrateurs](../deploy/configuration.md#pyleauth--jetons-oidc). Voir
[Révocation](../access/revocation.md).

| Commande | Effet |
|---|---|
| `pyle admin lock <nom> --reason "…" [--ttl 8h] [--sub]` | verrouille ; `--reason` est obligatoire, `--ttl` (`30m`, `8h`, `7d`) lève le verrou tout seul, `--sub` dit que `<nom>` est un identifiant Keycloak, pour quelqu'un que pyle n'a jamais vu |
| `pyle admin unlock <nom ou sub>` | lève le verrou |
| `pyle admin delegations` | liste les [certificats délégués actifs](cli-run.md#consulter-et-révoquer-une-délégation) |
| `pyle admin delegations --revoke <série> --reason "…"` | révoque la délégation et conserve les droits du parent |
| `pyle admin devices` | inventaire des [appareils](devices.md) |
| `pyle admin devices approve <id> [--reason "…"]` | approuve une inscription après vérification |
| `pyle admin devices revoke <id> --reason "…"` | révoque définitivement l’empreinte et ferme ses sessions |
| `pyle admin locks` | les verrous en vigueur |
| `pyle admin sessions` | les sessions ouvertes, toutes instances confondues |
| `pyle admin sessions kill <id>` | ferme une session |

`pyle admin requests / approve <id> / deny <id> [--reason …]` répondent aux
demandes d'accès temporaire ; il faut être d'un groupe approbateur, le rôle
`pyle-admin` seul ne fait que les lister (`--all` : celles déjà traitées
aussi). `approve` et `deny` écrivent une phrase, avec ou sans `--json`. Voir
[Accès temporaire sur demande](../access/access-requests.md#qui-répond).

`pyle admin audit` lit la piste d'audit : qui s'est connecté à quoi, sous
quel rôle, quand.

```sh
pyle admin audit --user alice --since 24h
pyle admin audit --session <id> --json
```

Filtres `--user`, `--sub`, `--event`, `--database`, `--session`, `--since`
(`30m`, `8h`, `7d`) et `--limit` (100 par défaut, 1000 au plus, les plus
récents d'abord). Le filtre `application` de l'API et de la console n'a pas
d'option ici. `--json` écrit un seul document, et non plus une ligne JSON par
événement ([Sorties JSON](cli-json.md#pyle-admin-audit)). Voir
[Audit et observabilité](../observability/audit.md).

`pyle admin replay --session <id>` relit ce qu'une session enregistrée a
exécuté, dans l'ordre, avec la durée et le résultat de chaque requête ;
`--json` donne une ligne JSON par ligne d'enregistrement. Voir
[Enregistrement des sessions](../observability/session-recording.md#relire).

Pour exporter le terminal d'une session SSH enregistrée au format asciinema v2,
utiliser `pyle admin replay --session <id> --export-cast session.cast`.
