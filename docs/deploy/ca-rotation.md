# Rotation de la CA utilisateurs

Remplacer la CA qui signe les certificats utilisateurs, sans coupure, quand
plusieurs instances sont mises à jour l'une après l'autre. Les commandes sont
celles de l'exemple Docker Swarm ([Déploiement](deployment.md#docker-swarm)).

Sur une seule instance, deux étapes suffisent
([Certificats et CA](../reference/certificates.md#rotation-de-la-ca)). Avec plusieurs
instances mises à jour l'une après l'autre, il y a un moment où l'une signe
déjà avec la nouvelle CA quand l'autre ne la connaît pas encore : les
certificats tout neufs seraient refusés une fois sur deux. D'où **trois
phases**, chacune étant une mise à jour progressive ordinaire :

| Phase | `ca.cert` / `ca.key` | `ca.trusted` | Effet |
|---|---|---|---|
| 0 — avant | ancienne | — | |
| 1 — faire connaître | ancienne | nouvelle | toutes les instances acceptent déjà la nouvelle CA, aucune ne signe avec |
| 2 — basculer | nouvelle | ancienne | les nouveaux certificats viennent de la nouvelle CA ; ceux de l'ancienne restent acceptés |
| 3 — retirer | nouvelle | — | au plus tôt une durée de certificat (`cert_ttl_secs`, 8 h) après la fin de la phase 2 |

Ne passer à la phase suivante qu'une fois **toutes** les instances sur la
précédente.

```sh
# Nouvelle CA, sur un poste de confiance.
docker run --rm -u "$(id -u)" -v "$PWD:/out" ghcr.io/plawn/pyled:0.3.0 \
    ca init --cert /out/user-ca-2.crt --key /out/user-ca-2.key
docker secret create pyle_user_ca_cert_2 user-ca-2.crt
docker secret create pyle_user_ca_key_2 user-ca-2.key
shred -u user-ca-2.key
```

Un secret Swarm ne se modifie pas : chaque phase change les secrets attachés
au service et le fichier du site. Remplacer le bloc `pyle.ca` dans
`application-site.yaml` à chaque phase.

**Phase 1**

```yaml
pyle:
  ca:
    trusted: [/run/secrets/pyle_user_ca_cert_2]
```

**Phase 2**

```yaml
pyle:
  ca:
    cert: /run/secrets/pyle_user_ca_cert_2
    key: /run/secrets/pyle_user_ca_key_2
    trusted: [/run/secrets/pyle_user_ca_cert]
```

**Phase 3**

```yaml
pyle:
  ca:
    cert: /run/secrets/pyle_user_ca_cert_2
    key: /run/secrets/pyle_user_ca_key_2
```

Après la phase 3, supprimer les secrets de l'ancienne CA
(`docker secret rm pyle_user_ca_cert pyle_user_ca_key`). Les utilisateurs
ne voient rien : leur certificat en cours reste accepté jusqu'à son
expiration, le suivant vient de la nouvelle CA.

Si la clé a fui, ne pas suivre ces phases : voir le
[runbook](runbook.md#la-clé-de-la-ca-a-fui).
