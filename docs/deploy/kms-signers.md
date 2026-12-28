# Signataires CA distants (Vault Transit & AWS KMS)

Par défaut, `pyled` lit la clé privée de la CA utilisateurs (`pyle.ca.key`) et de la CA bases (`pyle.database_ca.key`) depuis un fichier ou un secret monté PEM. En environnement exigeant (SOC 2, ISO 27001, PCI-DSS), il est possible de déléguer la signature X.509 à un **KMS distant** afin que la clé privée de la CA ne quitte jamais le coffre.

Définir `cert` et choisir entre `key` et `signer` pour chaque CA.
Dans l'image, `pyle.ca.key` a un chemin par défaut. Pour utiliser un
signataire distant, ajouter `key: ""` dans le bloc `ca` du fichier de site
afin d'effacer cette valeur héritée.

## Garanties communes

- **HTTPS obligatoire** : `addr` (Vault) et `endpoint_url` (AWS KMS) doivent utiliser `https://` (`http://` est toléré uniquement sur loopback en développement local).
- **Vérification de la clé publique au démarrage** : `pyled` interroge la clé publique réelle du KMS au boot et refuse de démarrer si elle ne correspond pas au certificat CA (`pyle.ca.cert` ou `pyle.database_ca.cert`).
- **Vérification locale de chaque certificat émis** : après signature distante, `pyled` vérifie localement la signature du certificat généré contre la clé publique de la CA avant de le retourner au client.
- **Séparation des deux CA** : `pyle.database_ca.signer` conserve l'interdiction absolue de partager la clé de la CA utilisateurs.

## HashiCorp Vault Transit (`kms-vault`)

```yaml
pyle:
  ca:
    cert: /etc/pyled/user-ca.crt
    key: ""
    signer:
      type: vault
      addr: "https://vault.internal:8200"
      mount: transit
      key_name: pyle-user-ca
      key_version: 1 # recommandé pour figer la version liée au certificat CA
      namespace: "admin/prod" # optionnel (Vault Enterprise)
      token_file: /vault/secrets/token # ou token: "${VAULT_TOKEN}"
      timeout_secs: 10
```

Algorithmes supportés : ECDSA P-256 (`sha2-256`), ECDSA P-384 (`sha2-384`) et Ed25519. Au démarrage, `pyled` lit `GET /v1/<mount>/keys/<key_name>`, puis signe via `POST /v1/<mount>/sign/<key_name>` (`marshaling_algorithm: asn1`).

## AWS KMS (`kms-aws`)

```yaml
pyle:
  ca:
    cert: /etc/pyled/user-ca.crt
    key: ""
    signer:
      type: aws_kms
      key_id: "arn:aws:kms:eu-west-1:123456789012:key/xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
      region: eu-west-1 # optionnel si AWS_REGION est défini
      timeout_secs: 10
```

- Réutilise la chaîne d'identifiants AWS standard (IRSA / EKS Pod Identity / rôle EC2 / profil partagé) avec signature SigV4.
- Algorithmes supportés : `ECDSA_SHA_256` (P-256) et `ECDSA_SHA_384` (P-384).
- Au démarrage, `pyled` vérifie `TrentService.GetPublicKey`.
- Lors de la signature (`TrentService.Sign`), `pyled` calcule le condensat SHA-256 / SHA-384 localement et envoie `MessageType: DIGEST`, ce qui évite la limite AWS de 4 096 octets du mode `RAW` même pour les certificats contenant de nombreux groupes.

## Features Cargo

Les backends `kms-vault` et `kms-aws` sont activés par défaut dans `pyle-proxy`. Pour compiler un binaire minimal sans KMS distant :

```sh
cargo build --release -p pyle-proxy --no-default-features
```
