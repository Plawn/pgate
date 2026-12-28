# Bases et instances

Pour une cible indépendante, utiliser `pyle.databases.<nom>`. Pour plusieurs
bases sur le même serveur, [partager une instance](#partager-une-instance).
Les deux formes peuvent coexister dans `application-site.yaml`.

## `pyle.databases.<nom>`

Le nom logique est celui que les clients demandent et que la politique cite.

| Clé | Défaut | Rôle |
|---|---|---|
| `engine` | `postgres` | `postgres`, `mysql`, `doris` ou `clickhouse`. Voir les [ports par moteur](../connections/multi-engines.md). |
| `host` | — (obligatoire) | Hôte de la cible. |
| `port` | selon le moteur | PostgreSQL 5432, MySQL 3306, Doris 9030, ClickHouse 8443 (8123 sans TLS). |
| `native_port` | absent | Port ClickHouse Native supplémentaire. Requiert un mot de passe, sans `log_queries` ni `record_sessions`. |
| `worker` | absent | [Relais privé](worker.md) pour PostgreSQL avec `tls: verify-full`. |
| `dbname` | le nom de l'entrée | Base sur la cible. |
| `tls` | `verify-full` | `verify-full` ou `disable`. `disable` n'a de sens que pour une base sur la même machine. |
| `tls_ca` | — | Bundle PEM des CA de la cible ; obligatoire en `verify-full`. |
| `tls_server_name` | `host` | Nom DNS ou IP à vérifier dans le certificat de la cible. Un nom DNS est aussi envoyé en SNI. |
| `tls_key_exchange` | `prefer-pq` | Échange de clés TLS vers la cible, mêmes valeurs que sur le port ([Échange de clés post-quantique](../connections/post-quantum.md)). `require-pq` demande `tls: verify-full` et une cible qui connaît l'hybride. |
| `auth` | selon le moteur | PostgreSQL utilise `scram`, les autres moteurs `password`. PostgreSQL accepte aussi `cert` et `rds-iam`, ClickHouse HTTP accepte `cert`. Ces deux méthodes exigent `tls: verify-full`. |
| `aws_region` | la région de l'environnement (`AWS_REGION`…) | Région AWS de l'instance, pour `auth: rds-iam` seulement ; refusée avec une autre méthode. Sans région nulle part, `pyled` ne démarre pas. Les identifiants AWS viennent de la chaîne standard, jamais de ce fichier. |
| `roles` | vide | Table `<rôle>: { read_only, password }` ou liste courte `[rôle1, rôle2]` (utile en `auth: cert` ou `auth: rds-iam`). `password` est interdit en `auth: cert` et `auth: rds-iam`. |
| `connect_timeout_secs` | 10 | Budget pour joindre la cible et s'y authentifier. |
| `operations` | vide | [Appels de procédures par rôle](../access/policy-review.md#approuver-une-opération-postgresql), avec `strict_audit`. |
| `strict_audit` | absent | [Audit préalable PostgreSQL](../observability/strict.md) avec `directory`, `signing_key_file` et `max_session_bytes`. |
| `log_queries` | `false` | `true` : chaque requête va dans la piste d'audit ([Audit et observabilité](../observability/audit.md#journal-des-requêtes)). |
| `log_queries_max_bytes` | 4096 | Au-delà, le texte journalisé est coupé. |
| `require_acr` | — | Niveau d'authentification demandé pour ouvrir la base : un nombre, un nom, ou la liste des niveaux acceptés ([Authentification renforcée par base](../access/step-up.md)). Un niveau numérique accepte les niveaux supérieurs. |
| `max_auth_age_secs` | — | Âge maximal de la connexion SSO à l'ouverture d'une session. `0` est refusé. |
| `record_sessions` | `false` | `true` : le texte SQL et l'issue de chaque requête vont dans l'archive de `pyle.recording` ([Enregistrement des sessions](../observability/session-recording.md)). Refusé au démarrage sans `recording.bucket`. |

Un `worker` ouvre un port dédié par base. Donner à chaque base concernée
sa propre entrée dans `pyle.databases` avec une adresse `worker.listen` distincte.

MySQL exige `tls: verify-full`. Pour PostgreSQL, voir la [connexion à la
cible](../reference/proxy.md#connexion-à-la-base-cible), le [certificat par
session](../connections/upstream-cert-auth.md) et le [jeton IAM RDS](../connections/upstream-rds-iam.md).

## Partager une instance

Dans cet extrait, les deux bases utilisent la même CA et les mêmes rôles.
Configurer aussi `pyle.database_ca` pour que `pyled` signe les certificats.

```yaml
pyle:
  instances:
    pg_prod:
      host: pg-prod-1.internal
      tls_ca: /run/secrets/pg_prod_ca
      auth: cert
      roles: [app_ro, app_rw]
      databases: [billing, users]
  policy:
    rules:
      - group: db-app-read
        databases: [billing, users]
        roles: [app_ro]
```

Le client demande `billing` ou `users`. `pg_prod` sert uniquement à organiser
la configuration. Chaque nom logique doit être unique dans l'ensemble de
`pyle.databases` et `pyle.instances`. Les [règles d'accès](../access/policy.md#plusieurs-bases)
et les [exigences par poste](../usage/devices.md) utilisent ce nom logique,
même si `dbname` désigne une autre base sur le serveur.

## Personnaliser une base

Voici une variante avec authentification SCRAM et des mots de passe
fournis par variables d'environnement. Dans la table `databases`, `users`
hérite de tous les réglages. `billing` ajoute un rôle et utilise un autre nom
sur PostgreSQL. `archive` n'expose que `archive_ro`.

```yaml
pyle:
  instances:
    pg_prod:
      host: pg-prod-1.internal
      tls_ca: /run/secrets/pg_prod_ca
      roles:
        app_ro:
          password: "${APP_RO_PASSWORD}"
      databases:
        users: {}
        billing:
          dbname: billing_v2
          log_queries: true
          roles:
            app_rw:
              password: "${BILLING_RW_PASSWORD}"
        archive:
          inherit_roles: false
          roles:
            archive_ro:
              password: "${ARCHIVE_RO_PASSWORD}"
```

- `roles` ajoute les nouveaux rôles. Redéfinir un rôle **remplace toute sa
  fiche**, y compris `password` et `read_only`. La forme courte `[app_ro]`
  équivaut à `app_ro: {}`, sans mot de passe et avec `read_only: false`.
  Le suffixe `_ro` ne donne aucun privilège particulier. Déclarer explicitement
  `read_only: true` pour les [délégations PostgreSQL](../usage/cli-run.md#déléguer-un-seul-rôle-postgresql).
- `inherit_roles: false` écarte les rôles communs. Les entrées `operations`
  restent héritées et se remplacent par nom de rôle.
- Chaque base peut redéfinir `strict_audit`, `connect_timeout_secs`,
  `log_queries`, `log_queries_max_bytes`, `record_sessions`, `require_acr`
  et `max_auth_age_secs`. Les paramètres de connexion, de moteur et
  d'authentification restent communs à l'instance.
- Déclarer un rôle le rend disponible pour la politique. Il faut encore
  autoriser son usage et régler ses privilèges sur le moteur.

Redémarrer `pyled` pour changer le catalogue. Les mots de passe issus d'un
[coffre externe](secrets.md) peuvent changer à chaud.
