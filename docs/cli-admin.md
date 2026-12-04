# Administration avec `pgate admin`

`pgate admin lock / unlock / locks / sessions` verrouillent une identité et
ferment des sessions ; réservé au rôle `pgate-admin`. Voir
[`revocation.md`](revocation.md).

`pgate admin requests / approve <id> / deny <id> [--reason …]` répondent aux
demandes d'accès temporaire ; il faut être d'un groupe approbateur, le rôle
`pgate-admin` seul ne fait que les lister (`--all` : celles déjà traitées
aussi). Voir [`access-requests.md`](access-requests.md#qui-répond).

`pgate admin audit` lit la piste d'audit : qui s'est connecté à quoi, sous
quel rôle, quand.

```sh
pgate admin audit --user alice --since 24h
pgate admin audit --session <id> --json
```

Filtres `--user`, `--sub`, `--event`, `--database`, `--session`, `--since`,
`--limit`. `--json` écrit un seul document, et non plus une ligne JSON par
événement ([`cli-json.md`](cli-json.md#pgate-admin-audit)). Voir
[`audit.md`](audit.md).

`pgate admin replay --session <id>` relit ce qu'une session enregistrée a
exécuté, dans l'ordre, avec la durée et le résultat de chaque requête ;
`--json` donne une ligne JSON par ligne d'enregistrement. Voir
[`session-recording.md`](session-recording.md#relire).
