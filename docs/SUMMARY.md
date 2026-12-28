# Sommaire

[Introduction](introduction.md)

# Utiliser Pyle

- [Guide utilisateur](usage/user-guide.md)
- [CLI `pyle`](usage/cli.md)
  - [Fichier projet `.pyle.toml`](usage/project-file.md)
  - [Appareils et révocation par poste](usage/devices.md)
  - [Postes administrés et attestation TPM](usage/enterprise.md)
  - [MDM macOS, certificats machine et `.pkg`](usage/macos-mdm.md)
  - [Démon local `pyle-agent`](usage/agent.md)
  - [`pyle run`](usage/cli-run.md)
  - [Identités de jobs OIDC](usage/workloads.md)
  - [Sorties JSON](usage/cli-json.md)
  - [Administration](usage/cli-admin.md)
- [Bastion SSH](usage/ssh.md)
- [Agents de code](usage/mcp.md)
  - [Claude Code avec pyle](usage/claude-code.md)
- [Compatibilité des clients](usage/compatibility.md)

# Déployer

- [Migrer de pgate à Pyle](deploy/migration-pyle.md)
- [Démarrage rapide en local](deploy/quickstart.md)
- [Déploiement](deploy/deployment.md)
  - [Rotation de la CA utilisateurs](deploy/ca-rotation.md)
  - [Signataires CA distants (Vault & AWS KMS)](deploy/kms-signers.md)
  - [Fournisseurs de secrets externes (Infisical & HTTP)](deploy/secrets.md)
- [Configuration de référence](deploy/configuration.md)
  - [Bases et instances](deploy/databases.md)
  - [Variables d'environnement](deploy/environment.md)
- [Runbook](deploy/runbook.md)
- [Capacité et reprise après panne](deploy/resilience.md)
- [Worker PostgreSQL privé](deploy/worker.md)

# Identités

- [Keycloak](identity/keycloak.md)
- [OIDC générique et SCIM 2.0](identity/oidc-scim.md)
- [Suivi de Keycloak](identity/keycloak-sync.md)
  - [Webhook de l'annuaire](identity/sync-webhook.md)

# Contrôler les accès

- [Politique d'accès](access/policy.md)
  - [Vérifier et rejouer les politiques](access/policy-review.md)
  - [Accès temporaire sur demande](access/access-requests.md)
  - [Authentification renforcée par base](access/step-up.md)
- [Révocation](access/revocation.md)
- [Limites de débit](access/rate-limits.md)

# Connexions et chiffrement

- [Authentification vers la base par certificat](connections/upstream-cert-auth.md)
  - [Jeton IAM vers Amazon RDS et Aurora](connections/upstream-rds-iam.md)
- [Échange de clés post-quantique](connections/post-quantum.md)

# Observer

- [Audit et observabilité](observability/audit.md)
- [Audit préalable PostgreSQL](observability/strict.md)
- [Export SIEM](observability/siem.md)
- [Enregistrement des sessions](observability/session-recording.md)
- [Console web](observability/console.md)

# Référence

- [Commandes générées depuis Clap](reference/cli.md)
- [API de contrôle](reference/api.md)
- [MySQL, ClickHouse, Apache Doris et SDK Rust](connections/multi-engines.md)
- [Port PostgreSQL](reference/proxy.md)
- [Certificats et CA](reference/certificates.md)

# Projet

- [Architecture](project/architecture.md)
- [Modèle de sécurité](project/security.md)
- [ADR 0001 — Socle r2e](project/adr/0001-socle-r2e.md)
- [Feuille de route Pyle — qualité et accès](project/roadmap/pyle.md)
- [Chantiers internes différés](project/roadmap/internal.md)
- [Feuille de route — Doris et ClickHouse](project/roadmap/multi-engines.md)
  - [Phase 1 — Socle multi-moteur](project/roadmap/multi-engines-socle.md)
  - [Phases 2 & 4 — ClickHouse](project/roadmap/multi-engines-clickhouse.md)
  - [Phase 3 — Apache Doris](project/roadmap/multi-engines-doris.md)
