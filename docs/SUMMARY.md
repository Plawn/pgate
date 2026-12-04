# Sommaire

[Introduction](introduction.md)

# Utiliser pgate

- [Guide utilisateur](user-guide.md)
- [CLI `pgate`](cli.md)
  - [Fichier projet `.pgate.toml`](project-file.md)
  - [`pgate run`](cli-run.md)
  - [`pgate mcp` : un agent de code](mcp.md)
  - [Claude Code avec pgate](claude-code.md)
  - [Sorties JSON](cli-json.md)
  - [Administration](cli-admin.md)
- [Compatibilité des clients](compatibility.md)

# Déployer et exploiter

- [Démarrage rapide en local](quickstart.md)
- [Déploiement](deployment.md)
  - [Rotation de la CA utilisateurs](ca-rotation.md)
- [Configuration de référence](configuration.md)
- [Keycloak](keycloak.md)
- [Suivi de Keycloak](keycloak-sync.md)
  - [Webhook de l'annuaire](sync-webhook.md)
- [Politique d'accès](policy.md)
  - [Accès temporaire sur demande](access-requests.md)
  - [Authentification renforcée par base](step-up.md)
- [Authentification vers la base par certificat](upstream-cert-auth.md)
  - [Jeton IAM vers Amazon RDS et Aurora](upstream-rds-iam.md)
- [Audit et observabilité](audit.md)
  - [Enregistrement des sessions](session-recording.md)
  - [Console web](console.md)
- [Révocation](revocation.md)
- [Limites de débit](rate-limits.md)
- [Échange de clés post-quantique](post-quantum.md)
- [Runbook](runbook.md)

# Référence

- [API de contrôle](api.md)
- [Port PostgreSQL](proxy.md)
- [Certificats et CA](certificates.md)

# Projet

- [Architecture](architecture.md)
- [Modèle de sécurité](security.md)
- [ADR 0001 — Socle r2e](adr/0001-socle-r2e.md)
