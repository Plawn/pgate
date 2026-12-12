# Déléguer les connexions à pgate-agent

Le démon facultatif `pgate-agent` réunit dans un processus les clés, la
session SSO et les tunnels d'un utilisateur. Il fonctionne avec les versions
de `pgated` qui prennent déjà en charge les moteurs utilisés. Les profils
enregistrés par `pgate login` restent indépendants.

Pour les postes administrés, consulter le [guide de déploiement](enterprise.md)
pour les signatures des exécutables, Touch ID, Windows Hello, l’arrêt au
verrouillage et l’attestation TPM côté serveur.

## Démarrer

Accorder à la CLI le rôle `demo_ro` sur `demo` pendant une heure.

```sh
pgate-agent --server https://pgate.example.com --lifetime 3600 \
  --allow "$(command -v pgate)=demo:demo_ro"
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
pgate agent ls
pgate agent run demo --role demo_ro -- psql -c 'select current_user'
pgate agent proxy demo --role demo_ro
```

`run` donne au processus enfant une URL et un mot de passe de tunnel
temporaire. `proxy` affiche dans le terminal privé le port local choisi
et le mot de passe. `--native` sélectionne ClickHouse Native si la cible le
permet. La fermeture du client libère son tunnel.

## Hodl et autres hôtes du SDK

Autoriser le **binaire** de Hodl, par exemple sur macOS en remplaçant le
chemin par celui de l'installation. Dans Hodl choisir `@agent` comme profil.

```sh
pgate-agent --server https://pgate.example.com \
  --allow "/Applications/Hodl.app/Contents/MacOS/hodl=events:analyst"
```

Le SDK vérifie le processus serveur en recherchant `pgate-agent` à côté
du client ou dans le répertoire d'installation par défaut. Si nécessaire,
définir `PGATE_AGENT_BIN` dans l'environnement du client avec le chemin
absolu du démon. Utiliser le même `PGATE_HOME` absolu pour les deux processus.

```rust
let access = pgate_client::broker::access().await?;
let lease = access.connect(&database, &role, None).await?;
// Garder lease avec le pool. Seuls le pilote et le tunnel ont besoin
// de lease.endpoint() et de lease.password().
```

## Limites de protection

- L'agent garde le jeton de renouvellement en mémoire et ne crée aucun
  profil sur disque. Il actualise les accès chaque minute et renouvelle
  le certificat quand il reste au plus deux minutes de validité.
  Un échec de renouvellement met fin à la session. `pgated` reste responsable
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
- L'interface locale permet seulement de lister les droits accordés et
  d'ouvrir un tunnel sur une cible autorisée. Chaque port de données exige
  son propre mot de passe. La liaison de boucle locale reste en clair.
  Éviter de journaliser les variables d'environnement, les liens SSO et
  les mots de passe locaux.
- Le mode `PGATE_KEY_STORE=file` est refusé. Sur macOS, la Secure Enclave
  est le choix par défaut. `memory` utilise une clé logicielle en mémoire.

## TPM 2.0 sous Linux et Windows

Activer `PGATE_KEY_STORE=tpm` avant le lancement de `pgate-agent` ou avant
un nouveau `pgate login`. Ce mode exige une signature ECDSA P-256 matérielle
et échoue si le fournisseur ne peut pas créer ou utiliser la clé. Le mode
par défaut sur ces systèmes reste `memory`.

Sous Linux, installer [tpm2-tools](https://tpm2-tools.readthedocs.io/en/latest/man/tpm2_sign.1/)
dans `/usr/bin`. L'utilisateur doit avoir accès à `/dev/tpmrm0` et à
`/dev/shm`. Les outils y manipulent un contexte protégé par le TPM dans un
répertoire temporaire privé. La valeur d'autorisation est transmise par un
tube. Sous Windows, un processus Windows PowerShell dédié utilise le
[Microsoft Platform Crypto Provider](https://learn.microsoft.com/en-us/windows/win32/seccertenroll/cng-key-storage-providers)
pour créer une clé de signature éphémère avec export désactivé.
