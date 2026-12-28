# Approuver et révoquer un poste

Pour une petite équipe, utiliser le mode **manuel**. Un administrateur vérifie
chaque nouvelle empreinte avant le premier accès aux bases. Si un ordinateur
est perdu, on peut révoquer son empreinte tout en laissant les autres postes
de la personne connectés.

## Activer le premier administrateur

1. Mettre à jour tous les serveurs qui acceptent la même CA avant de rendre
   la règle obligatoire. Les anciennes versions ignorent le champ appareil.
   Mettre à jour la CLI, l’agent et les applications qui embarquent le SDK.
   Utiliser une URL HTTPS stable pour l’API et une base d’état PostgreSQL
   commune. Une instance unique suffit.
2. Sur le poste administrateur, obtenir le sujet Keycloak exact avec
   `pyle status` avant la migration, ou dans l’annuaire. Exécuter sous
   le compte système qui utilisera pyle, avec son trousseau déverrouillé.

   ```sh
   pyle device id --server https://pyle.example.com --sub "$SUB_ADMIN"
   ```

3. Reporter le sujet et l’empreinte publique complète dans la configuration
   de chaque serveur. Conserver la valeur existante de `pyle.store.url`.
   Remplacer les deux exemples avant de redémarrer.

   ```yaml
   pyle:
     devices:
       mode: manual
       max_per_user: 3
       preapproved:
         "sujet-keycloak-admin":
           - "dev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
   ```

4. Se reconnecter avec `pyle login --force` et vérifier `pyle status` et
   `pyle admin devices`. L’administrateur doit déjà avoir le rôle
   `pyle-admin`. La préapprobation ne donne aucun rôle. En mode manuel on
   peut retirer cette entrée après inscription. Prévoir un second poste de
   secours ou garder la possibilité de modifier la configuration.

## Inscrire un collègue

Le collègue lance sa connexion habituelle. Il peut définir
`PYLE_DEVICE_NAME` pour choisir un libellé court. La première demande
renvoie un refus avec l’empreinte en attente. L’administrateur retrouve
le poste dans **Devices** sur la [console](../observability/console.md) ou en CLI.

```sh
pyle admin devices
pyle admin devices approve "$ID" --reason "Empreinte vérifiée avec Alice"
```

Comparer le sujet et **toute l’empreinte** avec la personne sur un canal
indépendant. Le libellé, le système, la version du SDK et le mode de stockage
de la clé mTLS sont déclaratifs. Ne jamais approuver sur le seul nom du poste.
Le collègue relance la connexion après approbation. `pyle device ls` affiche
ses postes. `pyle status --json` expose `device` et
`pyle admin sessions --json` expose `device_id` quand ils sont présents.
Le dernier contact correspond à une demande de certificat avec preuve valide.

## Perte ou remplacement

```sh
pyle admin devices revoke "$ID" --reason "Portable perdu"
pyle admin sessions --json
```

La décision est définitive pour cette empreinte, même si sa préapprobation
reste dans le fichier. Elle refuse les renouvellements et toute nouvelle
session utilisant ce certificat, y compris via un tunnel. Les sessions
ciblées sont fermées sur l’instance qui répond. Les autres instances sont
averties par PostgreSQL et relisent périodiquement l’état
(`pyle.store.resync_secs`, 3 secondes par défaut). Une panne d’état
peut retarder la fermeture des sessions en cours. Une ouverture avec
un certificat lié échoue si le registre ne répond pas.

Pour un remplacement, créer une nouvelle identité sur le poste de rechange
et vérifier son empreinte. En cas de perte avec suspicion de vol de jeton,
[verrouiller le compte](../access/revocation.md) et révoquer ses sessions
Keycloak. Le contrôle des appareils protège l’émission des certificats et
l’accès aux bases. L’API d’administration continue de vérifier le jeton
Keycloak et le rôle administrateur. Les événements `device_enrolled`,
`device_approved` et `device_revoked` alimentent l’audit.

## Identité et niveaux de confiance

Le SDK crée une clé Ed25519 par trousseau système, URL normalisée du serveur
et sujet Keycloak. `pyle logout` conserve cette identité. Les profils qui
partagent ce trousseau et ce couple URL et sujet peuvent retrouver la même
clé. Une nouvelle URL ou la perte de la clé peut créer une nouvelle inscription.
Le SDK refuse de rabattre cette clé sur un fichier si le trousseau est indisponible.
L’empreinte est `dev_` suivi du SHA-256 hexadécimal de la clé publique.
Une application ayant accès à cette entrée du trousseau peut utiliser la clé.
Cette empreinte ne garantit donc pas l’unicité physique d’une machine.

La clé mTLS reste distincte. L’agent conserve les clés de connexion et
continue de fournir des tunnels locaux aux applications autorisées. Le SDK
expose `Session::device()` et `Session::devices().await`. Le protocole SQL
reste identique sur PostgreSQL, MySQL, Apache Doris, ClickHouse HTTP et Native.

| Mode | Admission d’une nouvelle empreinte |
|---|---|
| `disabled` | Valeur initiale. Aucun enrôlement. |
| `manual` | En attente sauf préapprobation explicite. |
| `automatic` | Accord automatique après SSO et preuve de clé. Une nouvelle clé peut donc se réinscrire après révocation. |
| `preapproved` | Seuls les couples sujet et empreinte configurés sont admis. |
| `managed` | Inscription automatique avec [certificat machine MDM](macos-mdm.md) vérifié à chaque émission. |
| `attested` | Inscription automatique avec preuve TPM validée à chaque émission. |

Les postes en attente et approuvés comptent pour `max_per_user`.
Révoquer les demandes abandonnées pour libérer leur place. Pour interdire
un poste déjà inscrit, utiliser la révocation explicite.

### Restreindre un rôle sensible

```yaml
pyle:
  devices:
    mode: manual
    default: approved
    tpm_enrollment: /etc/pyled/tpm-enrollment.json
    databases:
      demo:
        require: approved
        roles:
          demo_rw: attested
```

`approved` impose un poste approuvé. `managed` exige en plus un certificat
machine vérifié avec `pyle.devices.mdm.ca_certs`. `attested` ajoute une
[preuve TPM Linux](enterprise.md#exiger-une-preuve-tpm-côté-serveur)
sur la **clé mTLS du certificat présenté**. La clé Ed25519 du poste reste
dans le trousseau. Un mode de stockage déclaré `tpm` ne vaut aucune preuve.
Utiliser `pyle.devices.tpm_enrollment` pour un parc mixte ou
`pyle.api.tpm_enrollment` pour imposer la preuve globalement. Les deux
réglages s’excluent. Le rôle effectivement accordé ne peut qu’augmenter
l’exigence de sa base. Les règles de groupes, d’authentification renforcée
et d’accès temporaire continuent de s’appliquer.

Pour une migration progressive, `optional` autorise les certificats sans
appareil sur les ressources concernées. Ces accès échappent à la révocation
par appareil. Les clients récents continuent de négocier l’enrôlement.
Les exigences MDM et TPM se cumulent. Par exemple, avec le mode global
`managed` et un rôle `attested`, ce rôle exige les deux preuves. En cas de retour à
`disabled`, retirer aussi les règles et renouveler les certificats liés
à un appareil, qui restent refusés sans registre actif.
