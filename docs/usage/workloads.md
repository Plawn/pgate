# Exécuter un job avec une identité OIDC

Mode expérimental testé avec des jetons de test signés et des services locaux.
Les trois profils de claims nécessitent encore un essai sur leurs fournisseurs.
Utiliser une instance dédiée avec son propre émetteur, audience, CA, stockage
et catalogue. Ne partager aucune clé de signature avec une instance humaine.
La console et SSH doivent être désactivés.

```yaml
pyle:
  console: { enabled: false }
  ssh: { enabled: false }
  auth:
    issuer: https://issuer.example.org
    jwks_url: https://issuer.example.org/keys
    audience: pyle-release
    workload:
      provider: github
      repository: org/app
      repository_id: "11"
      branch: main
      environment: production
      workflow_ref: org/app/.github/workflows/release.yml@refs/heads/main
      group: release-reader
```

Remplacer les URL par celles de l'émetteur de confiance, puis attribuer à
`release-reader` uniquement les rôles nécessaires dans les règles SQL.
Protéger la branche, le workflow et l'environnement chez le fournisseur.
La validation OIDC habituelle s'applique avant le contrôle des claims.
Les noms et identifiants doivent correspondre exactement. Les groupes et
rôles d'administration du jeton sont ignorés. Toute demande de droits ou
décision d'approbation est interdite. Aucun repli sur le login humain.

| Profil | Champs à fournir sous `workload` en plus de `provider` et `group` | Contraintes du jeton |
|---|---|---|
| `github` | `repository`, `repository_id`, `branch`, `environment`, `workflow_ref` | Push sur la branche, `sha`, `run_id` et `run_attempt` |
| `gitlab` | `project_path`, `project_id`, `branch`, `environment` | Pipeline de push sur une branche, `sha`, `pipeline_id` et `job_id` |
| `kubernetes` | `namespace`, `service_account`, `uid` du compte | Sujet du compte et objet `kubernetes.io` avec identité du compte et UID du pod |

Les identifiants numériques CI sont des chaînes. La fenêtre expire au plus
tôt entre `exp`, cinq minutes après `iat` et la durée du certificat autorisée
par le serveur. Le sujet est lié à une tentative GitHub, à un job GitLab ou
au couple compte et pod. L'événement `cert_issued` indique la source,
l'exécution et le commit quand il existe. La vérification locale ne consulte
pas le fournisseur lors de l'annulation d'un job ou de la suppression d'un pod.
Un jeton reste réutilisable dans cette fenêtre. Un jeton projeté plus ancien
que cinq minutes est refusé.

## Lancer la commande

Fournir le jeton seul par pipe ou depuis un fichier protégé. Fixer l'URL de
confiance dans la configuration protégée de la CI et le rôle de chaque base.

```sh
pyle run --workload-server https://ci.example.org demo --role demo_ro -- ./check < "$OIDC_TOKEN_FILE"
```

Le client ne crée aucun profil et ne renouvelle pas le certificat. Il remet
au processus les accès aux tunnels locaux et ferme son entrée standard.
Le processus hérite des autres variables et permissions du job. Éviter
d'exporter le jeton dans son environnement et contrôler son accès aux
fichiers du runner. Utiliser un runner isolé et un programme de confiance.
