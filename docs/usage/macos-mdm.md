# MDM macOS, certificats machine et `.pkg`

Cette page détaille le déploiement de `pyle` sur une flotte **macOS managée par MDM** (Jamf, Kandji, Mosyle, Fleet, Microsoft Intune…) avec preuve cryptographique côté serveur et packaging `.pkg` signé/notarisé.

## Principe général

Une vérification locale sur le poste (fichier de politique) ne suffit pas à elle seule : un utilisateur sur un Mac personnel pourrait contacter `pyled` directement. `pyle` combine donc trois couches :

1. **Certificat machine poussé par le MDM** (profil ACME Apple Silicon dans la Secure Enclave ou SCEP) signé par votre CA MDM interne.
2. **Preuve challenge-response côté `pyled`** : à chaque émission/renouvellement, le client signe le défi serveur (`DeviceChallenge`) avec la clé privée du certificat machine (dans le Keychain / Secure Enclave), et `pyled` vérifie la chaîne X.509 jusqu'à votre CA MDM.
3. **Posture & quarantaine en continu** : un webhook signé (`POST /api/v1/mdm/events`) ou un fournisseur HTTP générique (`pyle.devices.mdm.provider`) met à jour la table `pgate_mdm_posture` (indexée par numéro de série matériel, indépendante de la clé locale du poste) et coupe immédiatement les sessions actives en cas de non-conformité.

## Profils MDM macOS prêts à l'emploi

Deux modèles `.mobileconfig` sont fournis dans `deploy/mdm/macos/` :

- `deploy/mdm/macos/com.pyle.acme-device-cert.mobileconfig` : provisionne un certificat machine ECDSA P-256 non exportable dans la Secure Enclave via **ACME Managed Device Attestation** (macOS 13.1+).
- `deploy/mdm/macos/com.pyle.policy.mobileconfig` : déploie les **Managed Preferences** sur le domaine `com.pyle.policy` (`require_hardware_key`, `require_mdm_cert`, `mdm_cert_issuer_cn`, `stop_on_lock`, `max_lifetime_secs`).

Sur macOS, `/Library/Managed Preferences/com.pyle.policy.plist` (vérifié `root:wheel`, non modifiable par groupe/autres) est **fusionné clé par clé** par-dessus `/Library/Preferences/pyle/policy.json`, afin qu'un profil MDM partiel ne supprime jamais une restriction locale existante (comme `trusted_signers`).

Lorsque `require_mdm_cert: true` est actif :

- Le client refuse une émission directe (`HTTP 200` sans défi `202`) provenant d'un serveur mal configuré.
- Le client vérifie que le certificat utilisateur émis porte bien `mdm_verified: true`.
- La sélection dans le Keychain macOS parse les certificats X.509 (`x509-parser`), ignore les certificats expirés, compare le **CN exact de l'issuer** (`mdm_cert_issuer_cn`), déduit l'algorithme de signature du SPKI (P-256, P-384 ou RSA) et joint automatiquement les certificats intermédiaires trouvés dans le Keychain.

## Configuration côté `pyled`

```yaml
pyle:
  devices:
    mode: managed
    default: managed
    mdm:
      ca_certs:
        - /etc/pyled/mdm-ca.pem
      serial_source: cn # cn | subject_serial | san_dns | san_uri | { oid: "1.2.840..." }
      require_client_auth_eku: true
      webhook_secret: "${PYLE_MDM_WEBHOOK_SECRET}"
      max_posture_age_secs: 3600
      # Optionnel : synchronisation pull générique (Jamf, Kandji, Fleet, Intune…)
      provider:
        name: mdm
        url: "https://mdm.example.com/api/devices/{serial}"
        auth_header: Authorization
        auth_token: "Bearer ${PYLE_MDM_TOKEN}"
        compliant_path: "status.compliant"
        managed_path: "status.managed"
        reason_path: "status.reason"
        interval_secs: 300
```

- **Exigences cumulatives** : `managed` (MDM) et `attested` (TPM) sont des propriétés indépendantes combinées par union entre le mode global, la base et le rôle.
- **EKU strict** : quand `require_client_auth_eku: true`, `pyled` exige explicitement la présence de l'extension `id-kp-clientAuth` sur le certificat feuille.
- **Quarantaine durable** : l'état est stocké dans `pgate_mdm_posture` par `mdm_serial`. Il survit au réenrôlement d'une nouvelle clé locale et aux événements reçus avant le premier enrôlement.
- **Synchronisation distribuée** : la boucle `mdm-sync` acquiert un bail PostgreSQL (`pgate_leases`) pour qu'une seule instance interroge le MDM à la fois, sur les postes actifs (24 h ou sessions ouvertes).

## Webhook de posture `POST /api/v1/mdm/events`

Authentifié par signature HMAC-SHA256 (`X-Pyle-Signature: sha256=<hex>` avec horodatage anti-rejeu `X-Pyle-Timestamp`, fenêtre ±5 min, signé sur `<timestamp>.<body>`) ou `Authorization: Bearer <secret>` :

```json
{
  "serial": "C02MDM123456",
  "status": "non_compliant",
  "reason": "FileVault désactivé",
  "event_id": "evt-9f2c1a",
  "observed_at": 1798320000,
  "version": 42
}
```

Les événements en doublon (`event_id`) ou plus anciens (`observed_at` / `version`) sont ignorés (`"applied": false`) afin qu'un ancien événement conforme ne puisse jamais lever une quarantaine plus récente.

## Construire un `.pkg` macOS signé et notarisé

Le paquet macOS cible les Mac Apple Silicon. Extrayez l’archive
`pyle-v0.2.0-aarch64-apple-darwin.tar.gz` dans `./arm64`. Le script
`scripts/build-macos-pkg.sh` vérifie l’architecture des trois exécutables
et installe `pyle`, `pyle-agent` et `pyle-session` dans `/usr/local/bin/`.
Les signatures optionnelles pour `trusted_signers` sont générées après `codesign`.

```sh
# Dry-run non signé en local
sh scripts/build-macos-pkg.sh --unsigned 0.2.0 ./arm64 ./dist/pyle-unsigned.pkg

# Signature Developer ID + notarisation Apple (pour déploiement MDM)
APPLE_DEVELOPER_ID_APP="Developer ID Application: Acme Corp (TEAMID)" \
APPLE_DEVELOPER_ID_INSTALLER="Developer ID Installer: Acme Corp (TEAMID)" \
APPLE_NOTARY_KEY_PATH="./AuthKey_XXXX.p8" \
APPLE_NOTARY_KEY_ID="XXXX" \
APPLE_NOTARY_ISSUER_ID="00000000-0000-0000-0000-000000000000" \
sh scripts/build-macos-pkg.sh 0.2.0 ./arm64 ./dist/pyle.pkg
```

Le job `macos-pkg` de `.github/workflows/release.yml` signe et notarise
le paquet quand les identifiants Apple sont configurés. Sinon, le nom du
paquet se termine par `-aarch64-apple-darwin-unsigned.pkg`.
