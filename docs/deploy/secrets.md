# Fournisseurs de secrets externes (Infisical & HTTP générique)

`pyled` résout `${infisical:<clé>}` et `${http:<clé>}` dans la configuration
au démarrage. On peut les utiliser seuls (par exemple pour un PEM en ligne)
ou dans une chaîne comme l'URL de la base d'état. Seuls les **mots de passe
des rôles des bases cibles** sont relus à chaud.

Les deux fournisseurs sont **optionnels** : si la section `infisical:` ou `http:`
est absente de `application.yaml`, le fournisseur reste inactif et n’effectue
aucun appel réseau. Pour désactiver un fournisseur déclaré dans une couche
précédente (ex. en développement local), poser `enabled: false`.

## Infisical (`${infisical:<clé>}`)

Configuration au niveau racine de `application.yaml` (hors `pyle:`) :

```yaml
infisical:
  url: "https://app.infisical.com" # ou instance auto-hébergée
  project-id: "proj_123"
  environment: "${APP_ENV:prod}"
  secret-path: "/pyle" # défaut : "/"
  recursive: false
  # Universal Auth (recommandé) :
  client-id: "${INFISICAL_CLIENT_ID}"
  client-secret: "${INFISICAL_CLIENT_SECRET}"
  # Alternative : jeton statique
  # token: "${INFISICAL_TOKEN}"
  poll-interval: "60s" # optionnel : active la rotation périodique
  cache-ttl: "5m"
  timeout: "10s"
  ca-cert-path: "/etc/pyle/internal-ca.pem" # optionnel (PKI interne)
```

## Fournisseur générique HTTP/JSON (`${http:<clé>}`)

Permet de brancher n’importe quel coffre HTTP/JSON (HashiCorp Vault / OpenBao KV
v2, API interne, etc.) en mode `bulk` (une requête retourne une map JSON
clé → valeur) ou `per-key` (une requête par secret via `{key}` dans l’URL) :

```yaml
http:
  url: "https://vault.internal:8200/v1/secret/data/pyle"
  mode: "bulk" # "bulk" (défaut) ou "per-key"
  data-path: "data.data" # chemin pointé ou JSON Pointer ("/data/data")
  auth-header-name: "X-Vault-Token"
  auth-header-value: "${VAULT_TOKEN}"
  # Alternative :
  # bearer-token: "${SECRETS_TOKEN}"
  poll-interval: "60s"
  timeout: "10s"
  ca-cert-path: "/etc/pyle/internal-ca.pem" # optionnel
```

## Utilisation et rotation à chaud

```yaml
pyle:
  store:
    url: "postgres://pyle:${infisical:PYLE_STORE_PASS}@store.internal:5432/pyle"
  databases:
    prod:
      host: db.internal
      tls_ca: /etc/pyle/db-ca.crt
      roles:
        app_ro:
          password: "${infisical:PROD_DB_RO_PASSWORD}"
```

Un secret manquant sans valeur de repli empêche le démarrage. Dans une
URL, utiliser un mot de passe déjà encodé pour cette partie de l'URL.

### Quel mot de passe est actualisé ?

| Déclaration du rôle | Chemin suivi par `pyled` |
|---|---|
| Base indépendante | `pyle.databases.<base>.roles.<rôle>.password` |
| Rôle commun à une [instance](databases.md#partager-une-instance) | `pyle.instances.<instance>.roles.<rôle>.password` |
| Rôle ajouté ou remplacé pour une base | `pyle.instances.<instance>.databases.<base>.roles.<rôle>.password` |

Les bases qui héritent d'un rôle utilisent la même référence. Si une base
redéfinit ce rôle, préciser à nouveau son `password` dans la définition locale.

Avec `poll-interval`, le fournisseur actualise les secrets en arrière-plan.
Les nouvelles connexions utilisent la valeur actualisée. Les sessions déjà
authentifiées restent ouvertes.

Sur PostgreSQL, si la cible refuse l'authentification avec `28P01` ou `28000`,
`pyled` demande une actualisation, au plus une fois toutes les cinq secondes
par référence. Il retente la connexion **une seule fois et seulement si la
valeur a changé**. Ce mécanisme est indépendant du rechargement de la
[politique par `SIGHUP`](../access/policy.md#rechargement-à-chaud).
