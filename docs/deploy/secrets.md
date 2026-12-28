# Fournisseurs de secrets externes (Infisical & HTTP générique)

`pyled` peut résoudre ses secrets depuis un coffre externe via les placeholders
`${infisical:<clé>}` et `${http:<clé>}` (fournis par `r2e-secrets`). Ils
fonctionnent partout dans `application.yaml` (y compris en interpolation comme
`postgres://pyle:${infisical:STORE_PASS}@db:5432/pyle`, ou pour des PEM en ligne)
et supportent la **rotation à chaud sans redémarrage** pour les mots de passe des
rôles de bases cibles (`pyle.databases.<base>.roles.<rôle>.password`).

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

- **Au démarrage** : tous les secrets référencés sont résolus avant l’ouverture
  des ports (échec immédiat si un secret manque, sauf valeur par défaut
  `${infisical:CLE:defaut}`).
- **À chaud (bases cibles)** :
  - si `poll-interval` est défini, les mots de passe des rôles sont rafraîchis en
    arrière-plan ;
  - sur PostgreSQL, si la cible refuse le mot de passe (`28P01` / `28000`) avant
    le prochain cycle de polling, `pyled` déclenche un rafraîchissement à la
    demande (borné par un cooldown de 5 s) et retente une fois la connexion.
