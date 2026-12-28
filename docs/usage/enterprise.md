# Déployer pyle sur des postes administrés

Pour approuver chaque appareil et isoler un poste perdu, voir la
[gestion des appareils](devices.md). Elle fonctionne avec un serveur unique.

Pour un parc mixte, commencer par la politique locale et les tunnels de
[pyle-agent](agent.md). Conserver le certificat et sa clé dans le processus
de l’agent. Autoriser uniquement les exécutables et les rôles nécessaires.
Un client SQL reçoit alors un accès temporaire au tunnel local.

La politique de l’agent s’applique à ses propres connexions. Les autres
clients peuvent toujours faire leur propre SSO auprès de pyled si le serveur
les accepte. Pour imposer une preuve matérielle à chaque émission, utiliser
un déploiement dédié avec la politique TPM décrite plus bas.

## Administrer les postes

Déployer le fichier JSON avec l’outil de gestion du parc. Redémarrer les
applications et les agents après un changement. Sans fichier, les réglages
historiques restent actifs. Un fichier vide au sens JSON (`{}`) interdit déjà
les clés et jetons de renouvellement sur disque. Un JSON invalide ou un champ
inconnu bloque le chargement.

| Système | Chemin fixe | Protection attendue |
|---|---|---|
| macOS | `/Library/Preferences/pyle/policy.json` | répertoire et fichier appartenant à root, sans écriture groupe ou autres |
| Linux | `/etc/pyle/policy.json` | mêmes droits que sur macOS |
| Windows | `C:\Program Files\pyle\policy.json` | ACL NTFS en écriture pour les administrateurs et SYSTEM uniquement, à contrôler au déploiement |

Exemple pour macOS et Windows avec une durée maximale d’une heure.

```json
{
  "allow_file_credentials": false,
  "require_hardware_key": true,
  "require_user_verification": true,
  "stop_on_lock": true,
  "max_lifetime_secs": 3600
}
```

- `allow_file_credentials` concerne les clés privées et les jetons de
  renouvellement. Il reste possible d’enregistrer les certificats publics
  et les métadonnées des profils. Supprimer les anciens profils en mode
  fichier avec `pyle logout` et révoquer les sessions avant migration.
- `require_hardware_key` sélectionne Secure Enclave sur macOS ou TPM sous
  Windows et Linux. Toute demande de clé logicielle échoue. Pour les profils
  persistants, prévoir aussi un trousseau système disponible dans la session.
  L’agent garde le jeton en mémoire.
- `require_agent_delegation: true` impose le [mode délégué](agent.md#déléguer-un-rôle-en-lecture-seule)
  même si le lanceur omet `--delegate`. Le SDK refuse alors un agent qui
  n’annonce pas ce mode. Déployer ensemble l’agent, les clients et le
  compagnon de session avant d’activer cette clé. Elle est désactivée par
  défaut pour conserver les tunnels existants.
- `require_user_verification` exige Touch ID ou Windows Hello au lancement
  de l’agent, avant le navigateur, puis pour chaque tunnel en mode délégué.
  Hello peut utiliser le PIN selon la
  configuration du poste. Sous Linux, omettre cette option ou la mettre
  à `false`. L’activer sur Linux bloque le démarrage.
- `stop_on_lock` ferme l’agent et les tunnels à la perte de la session ou du
  moniteur. Sous Linux, le bureau doit alimenter correctement `LockedHint`
  dans logind. La vérification a lieu chaque seconde et peut manquer un
  verrouillage très bref. Sous macOS, valider les notifications et l’indicateur
  de verrouillage sur chaque version du système prise en charge.
- `max_lifetime_secs` plafonne la durée à partir du déverrouillage local,
  entre 1 et 86400 secondes. Une valeur plus courte passée avec `--lifetime`
  reste prioritaire. La fermeture impose un nouveau lancement et un nouveau
  parcours SSO. La session du navigateur peut encore être ouverte.

Hors politique, essayer `--require-user-verification` et `--stop-on-lock`
séparément. Sur macOS et Windows, installer le compagnon `pyle-session`
fourni dans l’archive à côté de `pyle-agent`. Vérifier sur un poste pilote
le refus utilisateur, la veille, le verrouillage pendant le SSO et la
fermeture d’une connexion SQL active. Ne pas déployer sur un bureau qui ne
signale pas correctement le verrouillage.

En mode délégué, la clé du tunnel suit la même politique matérielle que
celle de l’agent. Chaque demande exécute à nouveau les preuves configurées.
Sous Linux, l’attestation TPM côté serveur demande une clé d’attestation
enrôlée. Sur macOS, `require_mdm_cert` exige le certificat machine du
trousseau. La génération locale d’une clé matérielle et la vérification
de cette clé par la passerelle sont deux contrôles distincts.

Pour tester la politique sur un poste pilote, ajouter
`"require_agent_delegation": true` au JSON et redémarrer l’agent sans
`--delegate`. Avec un exécutable autorisé, vérifier que
`pyle agent ls --json` indique `"delegated": true`. Si la confirmation est
activée, refuser une demande puis en accepter une nouvelle. Seule la seconde
doit ouvrir un tunnel. Vérifier son numéro de série dans
`pyle --json admin delegations` depuis un compte administrateur.

## Autoriser des binaires signés

Installer les exécutables, bibliothèques et signatures dans des répertoires
protégés contre les modifications par les utilisateurs. Conserver la clé de
signature Ed25519 dans l’infrastructure de publication. Après la signature
native éventuelle, signer les octets définitifs de chaque exécutable avec
OpenSSL 3 ou le service de signature de l’organisation.

```sh
sh scripts/sign-executable.sh agent ./pyle-agent "$SIGNING_KEY_URI"
sh scripts/sign-executable.sh session ./pyle-session "$SIGNING_KEY_URI"
sh scripts/sign-executable.sh application ./pyle "$SIGNING_KEY_URI"
sh scripts/sign-executable.sh application ./Hodl "$SIGNING_KEY_URI"
```

Adapter les chemins au paquet. Sur Linux, omettre le compagnon. Le script
crée `<exécutable>.sig` et affiche la clé **publique** SPKI DER en base64.
Ajouter le champ `trusted_signers` à la politique avec une liste non vide
de ces clés publiques. Le champ absent désactive ce contrôle. Pour une
rotation, déployer les deux clés, remplacer les signatures, puis retirer
l’ancienne clé et redémarrer les processus.

Le message signé est le préfixe UTF-8 `pyle-v1:`, le rôle
(`agent`, `session` ou `application`), un saut de ligne LF et les 32 octets
bruts du SHA-256 du fichier. La signature Ed25519 brute fait 64 octets.
Les archives des prochaines releases GitHub ont aussi une attestation de
provenance vérifiable avec `gh attestation verify ARCHIVE -R Plawn/pgate`.

Cette vérification porte sur le fichier. Utiliser les contrôles d’exécution
du système pour imposer les versions, les signatures natives et l’intégrité
des bibliothèques chargées. Le contrôle par chemin et par signature couvre
toutes les invocations du binaire par le compte. Autoriser une CLI généraliste
donne à ses appelants les mêmes droits. Pour réserver le tunnel à Hodl, ne
déclarer que son exécutable avec `--allow`.

## Exiger une preuve TPM côté serveur

**Périmètre actuel** — clients Linux avec TPM 2.0, tpm2-tools et clé
d’attestation (AK) préenregistrée. Ce mode refuse aussi les clients macOS
Secure Enclave, Windows TPM et les anciens clients sans preuve. Le format
de connexion aux bases et les tunnels restent identiques.

1. Faire valider par l’équipe de gestion du parc la provenance de chaque AK,
   son rattachement au TPM physique de la machine, ses attributs de signature
   restreinte et son caractère non migrable. Utiliser une AK ECDSA P-256,
   SHA-256, à handle persistant accessible à tpm2-tools sans saisie de secret.
   La hiérarchie propriétaire doit permettre la création d’une clé primaire.
   Un simple fichier SPKI ne prouve aucune de ces propriétés. Refuser toute
   clé transmise directement par un utilisateur sans validation indépendante.
2. Sur le serveur, installer un JSON protégé en écriture. Chaque clé est
   exactement le `sub` du jeton Keycloak et chaque valeur est une liste
   de 1 à 16 clés publiques d’AK SPKI DER en base64. Exemple de structure
   à remplacer par les valeurs du parc.

   ```json
   {"sub-keycloak-du-collaborateur":["SPKI_DER_BASE64_DU_POSTE"]}
   ```

3. Activer la politique sur **tous** les nœuds émetteurs d’une même CA.
   Utiliser une base d’état PostgreSQL commune pour partager les défis.

   ```yaml
   pyle:
     api:
       tpm_enrollment: /etc/pyled/tpm-enrollment.json
     ca:
       cert_ttl_secs: 3600
   ```

4. Sur le poste Linux, déclarer `PYLE_KEY_STORE=tpm` et le handle
   `PYLE_TPM_AK` au format `0x81xxxxxx` puis lancer un nouveau SSO. Tester
   aussi une demande sans preuve et un poste non inscrit. Les deux doivent
   être refusés.
5. Pour retirer un poste, supprimer sa clé de la liste et redémarrer tous
   les émetteurs. Cette action agit sur les prochaines émissions. En cas
   d’incident, [verrouiller aussi le compte](../access/revocation.md) pour
   interrompre les sessions et bloquer les certificats déjà délivrés.

Pour chaque émission et renouvellement, le serveur génère un défi aléatoire
de 32 octets, valable 90 secondes pour ce seul sujet. Le TPM signe une
[preuve de création](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_certifycreation.1/).
Le serveur vérifie la signature de l’AK, le nom TPM calculé depuis la clé
du CSR et ses attributs, puis consomme le défi une fois. En mode autonome,
les défis sont perdus au redémarrage. Un refus produit un événement
`cert_refused` de motif `attestation`.

Cette preuve établit la création de la clé par le TPM associé à l’AK
enregistrée. Elle ne mesure ni l’état de démarrage du poste ni l’identité
de l’application. La vérification utilisateur de l’agent reste locale.
Le serveur ne peut pas distinguer une AK logicielle enregistrée par erreur
d’une AK matérielle légitime sur la seule base de sa clé publique.

## Exiger un poste sous MDM (macOS / générique)

Pour imposer qu’un poste macOS (ou tout autre OS géré) soit enrôlé dans un
MDM (Jamf, Kandji, Mosyle, Fleet, Intune…) sans dépendre d’un vendeur unique :

1. **Pousser un certificat machine via le MDM** (profil ACME Apple Silicon
   avec Secure Enclave — exemple dans `deploy/mdm/macos/com.pyle.acme-device-cert.mobileconfig` —
   ou SCEP) signé par votre CA MDM interne.
2. **Pousser les Managed Preferences macOS** (`deploy/mdm/macos/com.pyle.policy.mobileconfig`)
   sur le domaine `com.pyle.policy` (`require_mdm_cert: true`,
   `mdm_cert_issuer_cn: "Corp MDM CA"`). Le fichier géré par MDM
   `/Library/Managed Preferences/com.pyle.policy.plist` (vérifié `root:wheel`,
   sans écriture groupe/autres) est fusionné par clé par-dessus
   `/Library/Preferences/pyle/policy.json`, de sorte qu'un profil partiel ne
   supprime pas les restrictions locales existantes (comme `trusted_signers`).
3. **Configurer `pyled`** pour vérifier la CA MDM et exiger le niveau
   `managed` (globalement ou par base/rôle) :

   ```yaml
   pyle:
     devices:
       mode: managed
       default: managed
       mdm:
         ca_certs:
           - /etc/pyled/mdm-ca.pem
         serial_source: cn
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

4. **Quarantaine en temps réel** : pousser un événement signé HMAC-SHA256
   (`X-Pyle-Signature: sha256=<hex>`) ou Bearer sur `POST /api/v1/mdm/events`
   avec `{"serial":"C02…","status":"non_compliant","reason":"FileVault désactivé"}`
   met immédiatement le poste en quarantaine et ferme ses sessions SQL actives
   sur toutes les instances `pyled`.
