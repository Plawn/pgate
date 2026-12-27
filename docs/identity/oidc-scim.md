# OIDC générique et SCIM 2.0

Au-delà de Keycloak, `pgated` prend en charge tout fournisseur d'identité **OIDC standard** (Okta, Microsoft Entra ID, Google Workspace, Ping, OneLogin…) ainsi qu'un serveur **SCIM 2.0** (`/scim/v2`, RFC 7643 / 7644) pour le provisionnement et la révocation en temps réel.

## Mapping des claims OIDC (`pgate.auth`)

```yaml
pgate:
  auth:
    issuer: "https://corp.okta.com/oauth2/default"
    jwks_url: "https://corp.okta.com/oauth2/default/v1/keys"
    audience: "pgate-api"
    cli_client_id: "pgate-cli"
    # Chemin de claim simple ou imbriqué ("groups", "roles", "realm_access.roles")
    groups_claim: "groups"
    # Claim du nom d'utilisateur ("preferred_username", "email", "upn")
    username_claim: "email"
    # Groupes IdP accordant le rôle d'administration pgate (sans dépendre des rôles client Keycloak)
    admin_groups:
      - "pgate-admins"
```

- **Révocation immédiate des droits admin** : si un administrateur reçoit ses droits via `admin_groups` et est retiré de ce groupe, `pgated` recalcule ses droits effectifs après retrait de groupe à chaque appel `/api/v1/admin/*`, même si son JWT n'est pas encore expiré.
- **Compatibilité Keycloak** : sans ces clés, `pgated` conserve les valeurs par défaut (`groups`, `preferred_username`, `admin_role: pgate-admin`).

## Serveur SCIM 2.0 (`/scim/v2`)

Activer SCIM 2.0 nécessite une base d'état PostgreSQL (`pgate.store.url`) et un jeton dédié :

```yaml
pgate:
  scim:
    bearer_token: "${PGATE_SCIM_BEARER_TOKEN}"
    # Par défaut false : exige que externalId corresponde au `sub` OIDC canonique.
    allow_username_as_sub: false
```

### Routes exposées

Toutes les routes exigent `Authorization: Bearer <pgate.scim.bearer_token>` (comparaison en temps constant) :

| Route | Rôle |
|---|---|
| `GET /scim/v2/ServiceProviderConfig` | Capacités SCIM (`patch`, `filter`) |
| `GET /scim/v2/Schemas`, `GET /scim/v2/ResourceTypes` | Découverte RFC 7643 |
| `GET / POST /scim/v2/Users` | Liste (avec `?filter=userName eq "…"&startIndex=1&count=100`) et création |
| `GET / PUT / PATCH / DELETE /scim/v2/Users/{id}` | Lecture, remplacement, activation/désactivation et suppression |
| `GET / POST /scim/v2/Groups` | Liste (avec `?filter=displayName eq "…"`) et création |
| `GET / PUT / PATCH / DELETE /scim/v2/Groups/{id}` | Gestion atomique des membres (ajout, retrait ciblé, vidage complet `remove` sur `members`, remplacement validé) |

### Garanties de sécurité et de révocation

- **Verrous durables et isolés** : toute désactivation (`active: false`) ou suppression (`DELETE /Users/{id}`) pose un verrou sans expiration (`expires_at = NULL`, `author = "scim"`) et ferme immédiatement toutes les sessions SQL actives sur toutes les instances. Un cycle Keycloak ultérieur ne peut pas lever un verrou posé par SCIM.
- **Soft-delete tombstone** : `DELETE /Users/{id}` applique d'abord la révocation puis marque `deleted_at = now()` dans `pgate_scim_users` (un compte supprimé reste traçable et révoqué).
- **Atomicité des PATCH** : chaque `PATCH /Groups/{id}` s'exécute dans une transaction PostgreSQL unique (`FOR UPDATE`) et rejette toute opération inconnue ou valeur mal formée en `400`. Les conflits d'unicité renvoient `409 Conflict`.
- **Identité canonique** : `externalId` doit correspondre au `sub` OIDC (évitant toute divergence sur l'anti-auto-approbation JIT ou la révocation).
