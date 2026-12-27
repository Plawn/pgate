# Signataires CA distants (Vault Transit & AWS KMS)

Par défaut, `pgated` lit la clé privée de la CA utilisateurs (`pgate.ca.key`) et de la CA bases (`pgate.database_ca.key`) depuis un fichier ou un secret monté PEM. En environnement exigeant (SOC 2, ISO 27001, PCI-DSS), il est possible de déléguer la signature X.509 à un **KMS distant** afin que la clé privée de la CA ne quitte jamais le coffre.

## Garanties communes

- **HTTPS obligatoire** : `addr` (Vault) et `endpoint_url` (AWS KMS) doivent utiliser `https://` (`http://` est toléré uniquement sur loopback en développement local).
- **Vérification de la clé publique au démarrage** : `pgated` interroge la clé publique réelle du KMS au boot et refuse de démarrer si elle ne correspond pas au certificat CA (`pgate.ca.cert` ou `pgate.database_ca.cert`).
- **Vérification locale de chaque certificat émis** : après signature distante, `pgated` vérifie localement la signature du certificat généré contre la clé publique de la CA avant de le retourner au client.
- **Séparation des deux CA** : `pgate.database_ca.signer` conserve l'interdiction absolue de partager la clé de la CA utilisateurs.

## HashiCorp Vault Transit (`kms-vault`)

```yaml
pgate:
  ca:
    cert: /etc/pgated/user-ca.crt
    signer:
      type: vault
      addr: "https://vault.internal:8200"
      mount: transit
      key_name: pgate-user-ca
      key_version: 1 # recommandé pour figer la version liée au certificat CA
      namespace: "admin/prod" # optionnel (Vault Enterprise)
      token_file: /vault/secrets/token # ou token: "${VAULT_TOKEN}"
      timeout_secs: 10
```

Algorithmes supportés : ECDSA P-256 (`sha2-256`), ECDSA P-384 (`sha2-384`) et Ed25519. Au démarrage, `pgated` lit `GET /v1/<mount>/keys/<key_name>`, puis signe via `POST /v1/<mount>/sign/<key_name>` (`marshaling_algorithm: asn1`).

## AWS KMS (`kms-aws`)

```yaml
pgate:
  ca:
    cert: /etc/pgated/user-ca.crt
    signer:
      type: aws_kms
      key_id: "arn:aws:kms:eu-west-1:123456789012:key/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
      region: eu-west-1 # optionnel si AWS_REGION est défini
      timeout_secs: 10
```

- Réutilise la chaîne d'identifiants AWS standard (IRSA / EKS Pod Identity / rôle EC2 / profil partagé) avec signature SigV4.
- Algorithmes supportés : `ECDSA_SHA_256` (P-256) et `ECDSA_SHA_384` (P-384).
- Au démarrage, `pgated` vérifie `TrentService.GetPublicKey`.
- Lors de la signature (`TrentService.Sign`), `pgated` calcule le condensat SHA-256 / SHA-384 localement et envoie `MessageType: DIGEST`, ce qui évite la limite AWS de 4 096 octets du mode `RAW` même pour les certificats contenant de nombreux groupes.

## Features Cargo

Les backends `kms-vault` et `kms-aws` sont activés par défaut dans `pgate-proxy`. Pour compiler un binaire minimal sans KMS distant :

```sh
cargo build --release -p pgate-proxy --no-default-features
```
