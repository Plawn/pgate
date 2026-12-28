# Déléguer les connexions à pyle-agent

Le démon facultatif `pyle-agent` réunit dans un processus les clés, la
session SSO et les tunnels d'un utilisateur. Il fonctionne avec les versions
de `pyled` qui prennent déjà en charge les moteurs utilisés. Les profils
enregistrés par `pyle login` restent indépendants.

Pour les postes administrés, consulter le [guide de déploiement](enterprise.md)
pour les signatures des exécutables, Touch ID, Windows Hello, l’arrêt au
verrouillage et l’attestation TPM côté serveur.

## Démarrer

Accorder à la CLI le rôle `demo_ro` sur `demo` pendant une heure.

```sh
pyle-agent --server https://pyle.example.com --lifetime 3600 \
  --allow "$(command -v pyle)=demo:demo_ro"
```

Le navigateur s'ouvre pour un nouveau login. `--no-browser` affiche le lien
dans le terminal. Chaque `--allow` indique le chemin absolu de l'exécutable,
la base et le rôle. Répéter cette option pour donner plusieurs accès.
La durée par défaut est de huit heures, avec un maximum de 24 heures.
Le démon reste au premier plan. Ctrl-C ferme ses tunnels et déclenche une
tentative de révocation du jeton. Pour modifier les autorisations, relancer
le démon avec les nouvelles options.

Dans un autre terminal, utiliser l'un des clients autorisés.

```sh
pyle agent ls
pyle agent run demo --role demo_ro -- psql -c 'select current_user'
pyle agent proxy demo --role demo_ro
```

`run` donne au processus enfant une URL et un mot de passe de tunnel
temporaire. `proxy` affiche dans le terminal privé le port local choisi
et le mot de passe. `--native` sélectionne ClickHouse Native si la cible le
permet. La fermeture du client libère son tunnel.

## Déléguer un rôle en lecture seule

Lancer l’agent avec `--delegate` pour limiter chaque tunnel à un rôle
PostgreSQL permanent marqué `read_only: true`. Accorder uniquement les
privilèges de lecture nécessaires à ce rôle dans PostgreSQL.

```sh
pyle-agent --server https://pyle.example.com --delegate \
  --allow "$(command -v pyle)=demo:demo_ro"
```

Dans un autre terminal, vérifier que `delegated` vaut `true` puis lancer la commande.

```sh
pyle agent ls --json
pyle agent run demo --role demo_ro -- psql -c 'select current_user'
```

L’agent filtre les droits de l’exécutable avant de demander un certificat.
Il exclut les autres moteurs, les droits temporaires et les rôles absents
de la liste de lecture seule. La passerelle contrôle le rôle et les
exigences du poste à l’émission puis à la connexion SQL. L’agent vérifie
le sujet, le poste, la base et le rôle du certificat reçu. Si une ancienne
passerelle ignore la demande de délégation, l’ouverture échoue.

Chaque tunnel utilise une clé et un certificat distincts. Plusieurs
connexions peuvent emprunter ce tunnel. Après cinq minutes au plus, ou
plus tôt si le certificat expire, l’agent ferme le port et les connexions.
À l’expiration, `pyle agent proxy` quitte avec un diagnostic. Le processus
lancé par `pyle agent run` peut continuer sans accès à la base. Relancer
la commande pour obtenir un nouveau tunnel. Le champ `expires`
de `agent ls` décrit le certificat de l’agent. La durée d’une délégation
reste indépendante du renouvellement de ce certificat. Pour interrompre
une délégation précise, [révoquer son numéro de série](cli-run.md#consulter-et-révoquer-une-délégation).

Sur macOS ou Windows, ajouter `--require-user-verification` pour confirmer
la connexion initiale et chaque ouverture de tunnel délégué. Installer
`pyle-session` de la même version. La demande précise l’application, la
base et le rôle. Un refus, une absence de réponse ou une seconde demande
simultanée pendant la confirmation bloque l’ouverture concernée.

## Hodl et autres hôtes du SDK

Autoriser le **binaire** de Hodl, par exemple sur macOS en remplaçant le
chemin par celui de l'installation. Dans Hodl choisir `@agent` comme profil.

```sh
pyle-agent --server https://pyle.example.com \
  --allow "/Applications/Hodl.app/Contents/MacOS/hodl=events:analyst"
```

Le SDK vérifie le processus serveur en recherchant `pyle-agent` à côté
du client ou dans le répertoire d'installation par défaut. Si nécessaire,
définir `PYLE_AGENT_BIN` dans l'environnement du client avec le chemin
absolu du démon. Utiliser le même `PYLE_HOME` absolu pour les deux processus.

```rust
let access = pyle_client::broker::access().await?;
let lease = access.connect(&database, &role, None).await?;
// Garder lease avec le pool. Seuls le pilote et le tunnel ont besoin
// de lease.endpoint() et de lease.password().
```

## Limites de protection

- L'agent garde le jeton de renouvellement en mémoire et ne crée aucun
  profil sur disque. Il actualise les accès chaque minute et renouvelle
  le certificat quand il reste au plus deux minutes de validité.
  Un échec de renouvellement met fin à la session. `pyled` reste responsable
  des contrôles d'accès, du verrouillage et de la fin des sessions existantes.
- La communication passe par un socket Unix dans un répertoire privé ou
  un tube nommé sous Windows. Le démon vérifie le compte, l'identifiant de
  processus fourni par le système et le chemin de l'exécutable. Il compare
  l'identité du fichier et sa date de modification à celles du démarrage.
  Après une mise à jour du client, relancer le démon.
- **L'autorisation couvre toutes les invocations du binaire par ce compte.**
  Autoriser la CLI permet à tout programme qui peut la lancer de lui demander
  les accès accordés. Pour réserver l'accès à Hodl, autoriser uniquement son
  exécutable. Le contrôle par chemin ne garantit ni l'intégrité de toute
  l'application ni celle de ses extensions. Il suppose un poste de confiance.
- Avec `pyle agent run`, l’exécutable contrôlé est `pyle`. Le processus
  enfant reçoit les paramètres du tunnel et peut les partager. Un programme
  qui peut lire le profil principal, utiliser le trousseau ou relancer le SSO
  peut obtenir des droits indépendants de la délégation. Pour un programme
  non fiable, isoler son compte système et ses accès aux profils, au
  trousseau et au navigateur du parent.
- L'interface locale permet seulement de lister les droits accordés et
  d'ouvrir un tunnel sur une cible autorisée. Chaque port de données exige
  son propre mot de passe. La liaison de boucle locale reste en clair.
  Éviter de journaliser les variables d'environnement, les liens SSO et
  les mots de passe locaux.
- Le mode `PYLE_KEY_STORE=file` est refusé. Sur macOS, la Secure Enclave
  est le choix par défaut. `memory` utilise une clé logicielle en mémoire.

## TPM 2.0 sous Linux et Windows

Activer `PYLE_KEY_STORE=tpm` avant le lancement de `pyle-agent` ou avant
un nouveau `pyle login`. Ce mode exige une signature ECDSA P-256 matérielle
et échoue si le fournisseur ne peut pas créer ou utiliser la clé. Le mode
par défaut sur ces systèmes reste `memory`.

Sous Linux, installer [tpm2-tools](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_sign.1/)
dans `/usr/bin`. L'utilisateur doit avoir accès à `/dev/tpmrm0` et à
`/dev/shm`. Les outils y manipulent un contexte protégé par le TPM dans un
répertoire temporaire privé. La valeur d'autorisation est transmise par un
tube. Sous Windows, un processus Windows PowerShell dédié utilise le
[Microsoft Platform Crypto Provider](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers)
pour créer une clé de signature éphémère avec export désactivé.
