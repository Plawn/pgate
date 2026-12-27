# Certificats utilisateurs et CA interne

`pyled` signe lui-même les certificats clients de courte durée qui portent
l'identité SSO. Le code est dans la crate `pyle-ca`.

Cette CA ne sert **qu'aux certificats utilisateurs**. Le certificat serveur que
`pyled` présente sur ses ports est indépendant et peut venir de n'importe
quelle PKI (ACME, CA d'entreprise).

## Créer la CA

```sh
pyled ca init --cert /etc/pyle/user-ca.crt --key /run/secrets/pyle-user-ca.key
```

- Clé ECDSA P-256, certificat auto-signé, `pathLen = 0` (elle ne peut pas
  signer une autre CA), valable 10 ans (`--validity-days`), CN `pyle user CA`
  (`--common-name`).
- La clé est créée directement en mode `0600`. La commande refuse d'écraser un
  fichier existant et ne laisse pas de clé orpheline si l'écriture du
  certificat échoue.
- `--if-missing` : sort en succès sans rien écrire quand les deux fichiers
  sont déjà là, pour une tâche relancée à chaque démarrage (la démo de
  `docker-compose.yml`).
- La commande n'a besoin ni de configuration, ni de Keycloak, ni de base.

Qui détient la clé peut fabriquer l'identité de n'importe qui : elle se monte
comme un secret, et seul `pyled` la lit.

La CA se déclare dans la section `pyle.ca`
([Configuration de référence](../deploy/configuration.md#pyleca--ca-des-certificats-utilisateurs)).
L'émission elle-même passe par l'API de contrôle : voir [API de contrôle](api.md).

## Format d'un certificat utilisateur

| Champ                   | Valeur                                                        |
|-------------------------|---------------------------------------------------------------|
| Sujet                   | `CN = <sub Keycloak>` (64 caractères au plus)                 |
| Numéro de série         | 127 bits aléatoires ; forme texte : 32 caractères hexadécimaux minuscules |
| Validité                | de `émission − 60 s` à `émission + TTL`                       |
| Basic Constraints       | `CA:FALSE`                                                    |
| Key Usage               | `digitalSignature`                                            |
| Extended Key Usage      | `clientAuth`                                                  |
| Authority Key Identifier| celui de la CA                                                |
| Extension d'identité    | OID `1.3.6.1.4.1.32473.1.1`, **non critique**                 |

L'extension d'identité contient une `UTF8String` DER dont le texte est un
objet JSON :

```json
{"v":2,"username":"bob","groups":["db-app-read","db-app-write"],"admin":false,"acr":"1","auth_time":1796289242}
```

| Champ      | Sens                                                           |
|------------|----------------------------------------------------------------|
| `v`        | Version du schéma : 2. La version 1 (sans `acr` ni `auth_time`) est encore lue ; une version inconnue est refusée. |
| `username` | `preferred_username` Keycloak, pour l'affichage et les logs.   |
| `groups`   | Groupes Keycloak (noms courts), entrée de la politique d'accès.|
| `admin`    | Détient le rôle client `pyle-admin`.                          |
| `acr`      | Niveau d'authentification du login (claim `acr`), omis si le token n'en dit rien. |
| `device` | Champ optionnel signé portant `id` et `tpm_attested` pour un [poste inscrit](../usage/devices.md). |
| `auth_time`| Heure du login chez Keycloak (claim `auth_time`, secondes Unix), omise de même. Les deux servent à [`require_acr` et `max_auth_age_secs`](../access/step-up.md). |

Pour une [délégation](../usage/cli-run.md), le certificat X.509 utilise
exclusivement la version 3. Elle exige le champ
`"delegation":{"database":"demo","role":"demo_ro"}` et interdit les droits
administrateur. Les anciennes passerelles refusent cette version inconnue.
Les certificats ordinaires restent en version 2. Le sujet et la liaison
au poste restent ceux du parent.

Bornes, vérifiées à l'émission avec une erreur explicite : 128 groupes et
8 Kio de JSON au plus.

Faire évoluer le schéma : ajouter un champ optionnel ne change pas `v` (les
champs inconnus sont ignorés à la lecture) ; tout changement de sens incrémente
`v`, et la version précédente reste lue pendant une durée de certificat.
Une CLI ou un `pyled` antérieurs à la version 2 refusent ses certificats :
l'ordre de mise à jour est dans [Authentification renforcée par base](../access/step-up.md#mise-à-jour).

### À propos de l'OID

`32473` est le numéro d'entreprise réservé à la documentation (RFC 5612) :
pyle n'a pas encore d'arc OID enregistré. L'extension ne sort pas de la CA
interne et les certificats vivent quelques heures, donc l'OID se change en une
seule mise à jour le jour où un numéro (PEN IANA, gratuit) est attribué. À
faire avant toute diffusion hors de l'organisation.

## Ce que la CA garantit

- Le serveur ne voit jamais la clé privée de l'utilisateur : seul un CSR
  transite. Sa signature est vérifiée (preuve de possession), puis **seule sa
  clé publique est reprise**. Le sujet et les extensions demandés par le CSR
  sont ignorés : l'identité vient du token Keycloak validé.
- Clés acceptées : ECDSA P-256, ECDSA P-384, Ed25519. RSA est refusé.
- Vérification (`TrustStore`) : chaîne vers une CA de confiance, dates, usage
  `clientAuth`, via `rustls-webpki`. Un certificat utilisateur ne peut pas en
  signer un autre.
- Une fois le certificat vérifié, on en tire
  `{ identity { sub, username, groups, is_admin }, serial, not_after,
  issued_at }` ; `issued_at` distingue un certificat signé avant un retrait
  de groupe d'un certificat signé après.

Avant expiration, un accès se coupe en verrouillant l'identité
([Révocation](../access/revocation.md)) ; il n'y a pas de révocation par numéro de
série.

## Rotation de la CA

Avec une seule instance (plusieurs instances mises à jour l'une après
l'autre : trois phases, voir [Rotation de la CA utilisateurs](../deploy/ca-rotation.md)) :

1. Créer la nouvelle CA avec `pyled ca init` vers de nouveaux fichiers.
2. Pointer `cert` / `key` vers la nouvelle CA et lister l'ancien certificat
   dans `trusted`, puis redémarrer `pyled`. Les nouveaux certificats sont
   signés par la nouvelle CA ; ceux de l'ancienne restent acceptés.
3. Après une durée de certificat (8 h par défaut), retirer l'ancienne CA de
   `trusted` et détruire sa clé.
