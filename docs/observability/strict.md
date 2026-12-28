# Audit préalable PostgreSQL

Sur une cible sensible, `strict_audit` exige une trace locale signée
avant que le proxy ne relaie une trame client après authentification.
L’option est absente par défaut. L’[audit asynchrone](audit.md), les
exports SIEM et l’[enregistrement S3](session-recording.md) restent indépendants.

## Préparer une instance

Réserver un répertoire privé persistant par instance, accessible au compte
de `pyled`. Utiliser une clé Ed25519 dédiée au journal, distincte des CA et
de la clé TLS. Exemple de préparation avec OpenSSL dans un répertoire privé
vide, hors du dépôt et du répertoire des journaux.

```sh
umask 077
openssl genpkey -algorithm ED25519 -out audit.pem
openssl pkcs8 -topk8 -nocrypt -in audit.pem -outform DER -out audit.der
openssl pkey -in audit.pem -pubout -outform DER | tail -c 32 | openssl base64 -A > audit.pub
```

Distribuer séparément `audit.pub` aux vérificateurs. Protéger les deux
fichiers privés. Monter uniquement `audit.der` en lecture seule sur le serveur.
Ajouter le bloc suivant à la définition existante de la base.

```yaml
pyle:
  databases:
    billing:
      host: pg-billing.internal
      tls_ca: /etc/pyle/billing-ca.crt
      strict_audit:
        directory: /var/lib/pyle/audit
        signing_key_file: /run/secrets/audit.der
        max_session_bytes: 16777216
```

La limite inclut les signatures et le reçu final. Minimum de 4 096 octets,
16 Mio dans cet exemple. Elle s’applique à **une session**. Allouer un volume
avec quota, surveiller son espace libre et définir une rétention externe.
Une clé illisible, un répertoire absent ou un moteur différent de PostgreSQL
empêchent le chargement de la cible.

## Vérifier une session

```sh
pyle --json audit verify "$SESSION.audit" --public-key "$(cat audit.pub)"
```

Comparer le champ `session` à l’identifiant attendu dans le journal central.
Le format `pyle.audit.pg.v1` contient une ligne par reçu, avec une signature
en base64, une espace et le JSON signé. Le vérificateur contrôle la signature,
la session, la séquence à partir de zéro, le lien vers la signature précédente
et les reçus d’ouverture et de fin. Pour tourner la clé, drainer l’instance,
archiver les reçus avec la référence de la clé publique, changer la clé privée
et redémarrer. Garder les anciennes clés publiques pendant la rétention.

### Tester la rotation et les exports

Sur la base de test dédiée, le groupe `devices` enrôle un appareil, crée une
demande temporaire et la fait approuver par un second utilisateur. Il ouvre
ensuite deux sessions PostgreSQL avec le même certificat, la première avant
la rotation et la seconde après le chargement de la nouvelle clé par une
autre passerelle. Les deux sessions écrivent après la rotation. Le contrôle
exige que chaque fichier soit accepté avec sa propre clé publique et refusé
avec l’autre. Une session ouverte conserve son signataire initial.

Le test recueille les lots `http_batch` sur un serveur HTTP local. Il
rapproche le sujet, l’appareil, la demande et la session des reçus signés
avec les événements `pg_session_start` et `pg_session_end`. Le champ
`application_name` est une déclaration du client. L’identification du
processus exige une source indépendante sur le poste. Le test ne qualifie
ni l’ingestion chez un fournisseur SIEM ni la conservation en aval.

### Comportement en cas de panne

| Situation | Comportement |
|---|---|
| Création ou synchronisation initiale impossible | Refus avant le message de succès au client. |
| Trame après authentification | Synchronisation du reçu sur disque avant transfert. Un corps de plus de 1 Mio est refusé. |
| Écriture impossible ou budget épuisé | Interruption de la session. La trame en attente reste locale. Examiner les événements `strict_audit_failed`, `strict_audit_unavailable` et `strict_audit_incomplete`. |
| Arrêt brutal ou fin non enregistrée | Le fichier sans reçu final échoue à la vérification. Le conserver pour investigation. |
| S3 indisponible | La validation des reçus locaux reste indépendante du stockage distant. |

Le journal lie sujet, base, rôle et, si disponibles, appareil et demande.
Il conserve le type et la taille des trames, avec une empreinte SHA-256 du
corps de Query et Parse. Il ne contient ni SQL en clair, ni valeurs Bind,
ni contenu COPY, ni lignes de résultats. Les empreintes peuvent révéler
des requêtes prévisibles. Les autres options de journalisation peuvent
conserver du SQL en clair.

Un reçu prouve l’enregistrement d’une tentative. Une panne peut survenir
avant l’exécution ou le commit. La suppression d’un fichier entier ne se voit
qu’en rapprochant l’inventaire des sessions d’une source indépendante.
Le serveur laisse le transfert vers S3 à un processus externe.
Mesurer la latence des synchronisations avec la charge réelle avant activation.

## Rapport de contrôle indépendant

Un vérificateur peut conserver le résultat de la vérification avec une clé
Ed25519 distincte de celle du serveur. Préparer cette clé sur le poste de
contrôle comme ci-dessus, sous les noms `review.der` et `review.pub`.

```sh
pyle audit verify "$SESSION.audit" --public-key "$(cat audit.pub)" \
  --report "$SESSION.review" --signing-key-file review.der
pyle audit check-report "$SESSION.audit" "$SESSION.review" \
  --public-key "$(cat audit.pub)" --reviewer-key "$(cat review.pub)"
```

Le rapport signé lie l’heure déclarée du contrôle, la clé publique du
serveur, l’identifiant de session, le nombre de trames et l’empreinte SHA-256
du journal entier. Le second contrôle relit l’original. Il exige deux clés
publiques obtenues indépendamment des fichiers et échoue si le rapport ou le
journal a été altéré. Il ne prouve ni l’exécution des instructions ni
l’exhaustivité de l’inventaire.

## Archiver les reçus clos sur S3

Sur un poste de collecte isolé, installer Python 3.11 ou supérieur, le client
Pyle et `boto3==1.40.61` dans un environnement Python dédié. Configurer les
identifiants du SDK AWS et un bucket avec Object Lock. Utiliser une identité
limitée au préfixe `receipts/v1/` avec écriture, lecture des versions et
lecture et définition de la rétention. Ne pas lui donner les droits de
suppression ou de contournement de la rétention. Fournir la clé publique du
serveur par un canal indépendant.

```sh
python3 scripts/archive-receipts.py --bucket "$BUCKET" --public-key-file audit.pub \
  --mode GOVERNANCE --days 30 "$SESSION.audit"
```

Le nom du fichier doit correspondre à la session signée. Le script vérifie
une copie privée avec `pyle audit verify` puis demande une création
conditionnelle. Il relit la version déposée et contrôle son empreinte, le
mode et la date de rétention. Chaque succès produit une ligne JSON avec
l’identifiant de version à conserver dans un registre indépendant. Le mode
`COMPLIANCE` empêche la suppression avant échéance. Choisir la durée avec
le responsable de la conservation avant envoi.

Lancer ce traitement sur les sessions terminées depuis une tâche du site.
Une erreur produit un code de sortie non nul. Reprendre avec les mêmes
arguments après une panne. Si la clé existe, la reprise vérifie la version
courante sans remplacer l’objet ni prolonger sa rétention. Examiner toute
divergence ou absence de reçu. Le script ne supprime jamais l’original.
Surveiller l’espace local, la taille du répertoire temporaire et le délai
de collecte. Le test d’intégration couvre MinIO avec rétention GOVERNANCE.
