# Pyle — feuille de route technique et produit

Plan du 27 décembre 2026 établi sur `52c8ff1`. Le dépôt utilise désormais
**Pyle** (πύλη, porte). Les cases cochées correspondent à des critères vérifiés.
Une ligne qui regroupe plusieurs livrables reste ouverte tant qu’il en manque.

## État de l’implémentation

| Lot | Livré et testé localement | Prochaine vérification ou limite |
|---|---|---|
| 1. Qualité | [Migration Pyle](../../deploy/migration-pyle.md), 43 tests d’intégration du proxy, secrets serveur et client, CI, SSO Chrome, contrats, [schéma JSON](../../reference/pyle.schema.json) et [référence Clap](../../reference/cli.md). | Vérifier les installateurs et le retour arrière sur chaque OS. Maintenir l’[inventaire des secrets](../security.md) lors de chaque ajout. |
| 2. Politiques et SSH | Évaluateurs SQL et SSH, tests génératifs, [simulation, diff, rejeu, explication et observation](../../access/policy-review.md). [Client et serveur OpenSSH](../../usage/ssh.md), PTY, révocation, SCP classique, rsync, Git et export asciinema depuis MinIO. | Rejeu des décisions limité aux ouvertures PostgreSQL. SFTP indisponible. |
| 3. Audit | [Reçus PostgreSQL signés](../../observability/strict.md) avant transfert, rapport de vérification signé, [file persistante](../../observability/audit.md) avec reprise, déduplication et métriques, masquage SQL et terminal, export S3 avec Object Lock testé sur MinIO et rotation de clé vérifiée avec un collecteur HTTP local. | Vérifier le processus depuis le poste, qualifier le stockage sur AWS, éprouver une panne de volume réelle et mesurer le coût. |
| 4. Délégation | [Identités de jobs](../../usage/workloads.md), [registre et révocation individuelle](../../usage/cli-run.md), [approbation d’une procédure PostgreSQL](../../access/policy-review.md). | Fournisseurs réels, parcours MCP, isolation du poste et règles SQL plus générales. |
| 5. Réseaux privés | [Prototype de worker PostgreSQL](../../deploy/worker.md) en TLS mutuel, tests de déconnexion et [restauration de la base d’état](../../deploy/resilience.md). | Deux réseaux réels, bascule, déploiement progressif et endurance. |
| 6. Gouvernance et protocoles | [Console](../../observability/console.md) avec suivi SSH et simulation pour un tiers, [revue des droits](../../access/policy-review.md), contrôle Terraform et [MySQL 8.0](../../usage/compatibility.md#mysql-80). | Découverte automatique, Redis/Valkey et Kubernetes. |

### Résultats locaux sur macOS

- Le workspace Rust compte 612 tests réussis et 50 ignorés au passage
  standard. Les 43 tests d’intégration réservés du proxy sont passés
  séparément, ainsi que les deux tests serveur sur base isolée (consommation
  concurrente d’un challenge et reprise après perte d’un accusé de réception).
  Ces deux tests sont compilés chacun dans deux cibles. Restent deux tests
  du trousseau réel et un de la Secure Enclave.
- Les 11 tests Bun et la construction de la console passent. Chrome vérifie
  les réponses 403 et 200 des comptes de démonstration via Keycloak,
  le contraste à la connexion et la navigation au clavier vers les ressources
  et l’audit.
- Les 13 migrations SQL historiques sont inchangées. Sur des données de test,
  le passage de la version 13 à la 15, les restaurations des deux sauvegardes
  et le retour à la version 13 ont réussi. Le binaire local
  `pgated 0.1.3` a redémarré sur la copie restaurée.
- Formatage, Clippy, compilation du moniteur Swift, construction mdBook,
  actionlint, ShellCheck, Gitleaks, cargo-deny et cargo-audit vérifiés.
  Deux avertissements de maintenance restent suivis. La CI hébergée et
  la publication signée n’ont pas été exécutées.

### Reproduire les contrôles

- `cargo test --workspace --locked` exécute les tests ordinaires. La liste
  des 43 tests réservés aux environnements externes se contrôle avec
  `python3 scripts/integration-tests.py inventory`. Les tests du trousseau,
  du matériel et les deux tests serveur sur base isolée sont distincts.
  Sur la pile dédiée, lancer aussi `python3 scripts/state-recovery.py`.
- Sur la pile de développement dédiée, utiliser `python3 scripts/integration-tests.py compose`
  puis `python3 scripts/console-e2e.py`. Construire la console avant le serveur.
  Si Playwright ne dispose pas de Chromium, définir `PYLE_BROWSER_CHANNEL=chrome`
  avec Chrome installé. Pour MySQL, lancer `bash tests/e2e/mysql.sh`. Le
  [guide SSH](../../usage/ssh.md) décrit le lancement du groupe `openssh`.
  Les groupes `engines` et `devices` sont lancés par les scripts de bout en bout
  avec leurs services dédiés. Le job de capacité est planifié et manuel.
- Le relais local a tenu trois vagues de 1 000 connexions simultanées. Les cibles
  de 10 000 sessions et de 72 h restent à mesurer.
- Les contrôles de configuration, de chaîne d’approvisionnement et leurs
  limites sont décrits dans le [modèle de sécurité](../security.md).

## Cap et ordre de livraison

Permettre à un développeur, une application ou un agent IA d'accéder à une
ressource avec des droits temporaires, depuis un poste identifié. Pouvoir
expliquer la décision, révoquer l'accès et vérifier ce qui a été exécuté.

| Lot | Priorité | Résultat attendu | Dépendances |
|---|---|---|---|
| 1. Qualité et renommage | P0 | Tests exécutés, secrets protégés, migration reproductible | Aucune |
| 2. Politiques et SSH | P0 | Décisions cohérentes et explicables pour SQL et SSH | Tests de référence du lot 1 |
| 3. Audit | P0 | Une cible sensible peut exiger une trace durable | Tests de panne du lot 1, en parallèle du lot 2 |
| 4. Délégation | P1 | Droits distincts pour les personnes, la CI et les agents | Lots 2 et 3 |
| 5. Réseaux privés | P1 | Connexion sortante depuis un réseau distant | Lots 2 et 3, indépendant du lot 4 |
| 6. Gouvernance et protocoles | P2 | Administration interactive et nouvelles cibles selon la demande | Lots 2 et 3, lot 5 pour les cibles distantes |

P0 à P2 indiquent l'ordre proposé, sans engagement de calendrier.

## Ce qu'il faut préserver

- Un seul binaire serveur suffit sur un réseau simple. Conserver r2e pour
  l'intégration, le SDK Rust indépendant de la CLI et la console SolidJS.
- Conserver les noms métier validés, les états explicites par enum et les
  modules courts. Découper par responsabilité les gros fichiers SCIM, SIEM,
  KMS et SSH quand on les modifie. Isoler ces déplacements dans des commits dédiés.
- Maintenir les [clients PostgreSQL](../../usage/compatibility.md), les deux
  modes ClickHouse, Apache Doris et MySQL 8.0. Conserver des suites distinctes
  pour Doris et MySQL. ClickHouse Native ne décode pas le SQL.
- Garder le [fichier projet](../../usage/project-file.md), les tunnels
  [multi-bases de `run`](../../usage/cli-run.md), le SDK, Hodl, le
  [serveur MCP](../../usage/mcp.md) et le plugin Claude Code dans les tests de bout en bout.
- Préserver OIDC, SCIM, les certificats courts, l'authentification renforcée
  par cible, la révocation distribuée, les approbations temporaires et les
  modes TLS hybrides existants.

## Lot 1 — Rendre les régressions visibles

### 1.1. Tests d'intégration et pannes

- [x] Affecter chaque test ignoré à un environnement et à un job explicites.
  Le proxy compte 36 scénarios Compose, trois tests de moteurs ClickHouse
  et Doris et un test dans chacun des groupes `mysql`, `openssh`, `devices`
  et `capacity`.
- [x] Exécuter les 36 tests sur une pile isolée avec PostgreSQL, psql,
  Keycloak et MinIO. Isoler les données des suites qui partagent des verrous
  ou modifient l'annuaire. Réserver la charge à un job dédié. Suivre séparément
  les tests du client, du TPM et ceux propres à chaque OS.
- [x] Publier la liste des tests attendus, exécutés, ignorés et en échec.
  Faire échouer le job si un test obligatoire disparaît ou si son prérequis manque.
- [x] Mutualiser dans `pyle-testkit` la création des autorités de test et le
  relais TCP `Switch` qui coupe les connexions actives, refuse les suivantes
  puis rétablit le trafic.
- [x] Extraire dans `pyle-testkit` le fournisseur OIDC avec identités et
  émission de certificats, les serveurs PostgreSQL et S3 simulés et la
  cible OpenSSH isolée. Garder les adaptations de configuration dans le
  proxy. Le SDK et la CLI partagent le même fournisseur pour les tests de
  connexion, rotation et révocation des jetons.

**Validation.** Simuler une coupure pendant une session, vérifier la décision
et la reprise sans temporisation arbitraire. Montrer qu'un prérequis absent
fait échouer le job prévu. Conserver le rapport des pilotes SQL réels.

### 1.2. Secrets, dépendances et conventions Rust

- [x] Introduire `secrecy` et `zeroize` pour les secrets de configuration
  serveur, les jetons OIDC du client et les vérificateurs PKCE. L’accès
  explicite aux jetons change le code des appelants Rust du SDK.
- [x] Protéger les mots de passe locaux des tunnels et séparer les clés PEM
  empruntées à la configuration des copies chargées depuis des fichiers.
  Documenter les [adaptations du SDK et les limites](../security.md).
- [x] Dresser l’[inventaire des données sensibles](../security.md) et
  protéger les mots de passe, jetons, secrets OIDC et webhooks, URL
  configurées, clés de CA et clés d’annulation. Limiter les conversions
  vers le texte aux interfaces qui les exigent.
- [x] Remplacer les masquages manuels des jetons IAM, des identifiants
  amont, de la CA SSH amont et des paramètres HTTP du MDM. Conserver les
  implémentations qui omettent les signataires ou les certificats.
  Tester les erreurs, les sorties CLI et JSON, les événements envoyés au
  SIEM et les deux formats de `Debug` avec des marqueurs reconnaissables.
- [x] Ajouter `cargo deny`, `cargo audit`, Gitleaks, actionlint et ShellCheck.
  Épingler les outils et actions de CI. Documenter les choix de dépendances,
  sources et licences. Pour chaque exception, prévoir une justification,
  une condition de retrait et une date de réexamen.
- [x] Garder `unsafe_code = "forbid"` et interdire `dbg!` et `todo!` dans le
  workspace. Interdire `unwrap` et les impressions sur les flux standard
  hors tests dans les crates de politique, d’audit et de fixtures.
- [x] Sélectionner des contrôles Clippy sur les copies, le temps et la
  mémoire dans le workspace. Exiger `Debug` pour les types publics de
  `pyle-ca`, `pyle-policy` et `pyle-audit`. Motiver les exceptions dans les
  modules des serveurs de test.

**Validation.** Les tests de masquage passent avec des secrets imbriqués.
Les contrôles bloquent une régression sur une fixture de test et la CI reste
verte sans désactiver globalement une catégorie d'avertissements.

### 1.3. Contrats, documentation et interfaces

- [x] Générer la référence CLI depuis Clap et faire vérifier sa fraîcheur en CI.
  Conserver les guides manuels et [évaluer `schemars`](../../deploy/configuration.md).
- [x] Comparer les valeurs par défaut et 29 cas de désérialisation au
  [schéma de la section `pyle`](../../deploy/configuration.md) après substitution.
  Les contrôles entre champs restent dans le serveur.
- [x] Comparer les contrats de l'API HTTP, des sorties JSON, du MCP et des
  enregistrements à des exemples versionnés. Versionner l'enveloppe d'audit.
  Relire les anciennes sessions et expliciter toute rupture de compatibilité.
- [x] Centraliser le rendu CLI, garder stdout exploitable par les scripts et
  les diagnostics sur stderr. Tester les codes de sortie, les flux redirigés,
  `NO_COLOR` et les erreurs qui indiquent la prochaine action.
- [x] Ajouter des tests navigateur de la console avec SSO, visibilité selon
  les rôles, navigation clavier et contraste. Vérifier les refus côté API.

**Validation.** Un changement de drapeau CLI ou de champ obligatoire produit
un diff exploitable en CI. Les exemples publiés se chargent avec le vrai parseur.

### 1.4. Passer de pgate à Pyle

- [x] Renommer les crates et les binaires, y compris les ajouts SSH. Mettre
  à jour les références à `pyle`, `pyled`,
  `pyle-agent`, `pyle-session`, la console, les intégrations, les images,
  les tableaux de bord, les installateurs et les exemples.
  Garder les URL du dépôt actif jusqu'à sa migration.
- [x] Vérifier les noms de distribution et les exécutables des archives
  avant publication sur GitHub Releases. Le contrôle accepte exactement
  un paquet macOS universel, signé ou identifié comme non signé.
  Le [guide de migration](../../deploy/migration-pyle.md) précise les limites.
- [x] Publier le passage de `.pgate.toml`, `~/.pgate`, `PGATE_*` et de la
  section YAML `pgate` vers leurs équivalents Pyle. Définir la priorité
  en cas de doublon. Prévoir la migration des politiques MDM, du trousseau,
  des signatures, des clients OIDC et des intégrations avant le déploiement.
- [x] Couvrir les deux régressions observées dans l'essai de renommage.
  Calculer la place du nom du client MCP à partir de la limite de 63 octets
  et du préfixe réel. Réserver séparément les variables `PG*` de libpq et
  `PYLE_*` dans les noms de variables injectées par `run`.
- [x] Préserver les migrations SQL déjà appliquées, les tables et les canaux
  de notification existants. Vérifier la lecture des archives et le retour
  arrière sur une copie de la base d'état.
- [x] Refaire le retour arrière en démarrant le binaire historique.

**Validation.** Tester installation vierge et mise à jour sur Linux, macOS
et Windows. Vérifier qu'un poste administré conserve ses restrictions,
qu'une reconnexion fonctionne et que la révocation atteint toutes les instances.

## Lot 2 — Partager les décisions entre SQL et SSH

### 2.1. Extraire `pyle-policy`

- [x] Capturer les décisions actuelles de `policy/decide.rs` et de
  `ssh/policy.rs`. Couvrir les rôles implicites, les groupes multiples,
  les demandes en attente, l'expiration et les restrictions de redirection.
- [x] Isoler un évaluateur sans réseau, SQLx, Tokio ni r2e. Lui fournir
  l'identité, la cible typée, les règles, les droits temporaires et l'heure.
  Garder les contraintes de chaque protocole dans des modules distincts.
  Laisser le chargement, le stockage et le rechargement dans le serveur.
- [x] Distinguer accord, demande possible et refus. Produire les motifs à
  partir du même calcul. Limiter les explications visibles selon les droits
  pour éviter de révéler les ressources cachées.
- [x] Proposer `pyle explain`, `doctor`, `policy test`, `who-can` et `what-can`.
  Ajouter un diff avant application, un rejeu sur les sessions passées,
  un mode d'observation sans effet sur les accès et des suggestions
  de réduction des droits inutilisés. Signaler les données historiques manquantes.

**Validation.** Rejouer les cas de référence sans écart involontaire. À
contexte identique, la liste des accès, le simulateur et le proxy rendent
des décisions cohérentes. Une configuration invalide laisse l'ancienne active.

### 2.2. Propriétés et qualification SSH

- [x] Ajouter des tests génératifs reproductibles avec `proptest`. Vérifier
  le refus par défaut, l'expiration d'un droit isolé, l'ordre des règles
  équivalentes, les allers-retours des types métier et l'accord entre
  décision et explication. Garder chaque contre-exemple comme test de régression.
- [ ] Prévoir une campagne périodique de tests sur entrées générées pour
  les formats de configuration et les parseurs de protocoles avec `cargo-fuzz`. Borner le
  temps et la mémoire, conserver les cas minimaux et les rejouer en CI.
- [x] Exercer le bastion avec le client et le serveur OpenSSH, des certificats
  courts, une commande, un shell PTY, le contrôle d’hôte, la révocation en
  direct et l’export asciinema. Tester les redirections avec une cible simulée.
  Documenter la rotation des CA, la configuration et la [matrice SSH](../../usage/ssh.md).
- [x] Faire un aller-retour binaire avec SCP classique (`-O`) et rsync,
  pousser et cloner un dépôt Git. Relire le terminal avec la couche
  d’archivage du proxy depuis MinIO et vérifier l’export asciinema.
  Le sous-système SFTP reste indisponible.

**Validation.** Publier une matrice des clients et usages vérifiés. Une
session révoquée s'arrête, ses redirections aussi, et son rejeu reste lisible.

## Lot 3 — Pouvoir exiger une trace durable

- [x] Conserver le [mode asynchrone](../../observability/audit.md) et ajouter
  un mode strict par cible. Définir quand une session ou une requête doit
  attendre une écriture locale durable, être refusée ou être interrompue.
  Refuser la configuration si le protocole ne fournit pas la granularité exigée.
- [x] Ajouter une file persistante bornée, la reprise après redémarrage,
  la déduplication et des métriques de retard, saturation et perte. Distinguer
  panne de l'archive distante et impossibilité d'écrire localement.
- [x] Signer et chaîner les reçus locaux PostgreSQL. Ajouter
  `pyle audit verify` pour contrôler les signatures, l'ordre et les lacunes.
- [x] Transférer les journaux signés par session vers S3 avec Object Lock.
  Vérifier la rétention et le contenu de la version déposée, y compris à la
  reprise. La collecte est à planifier séparément du serveur.
- [ ] Achever la corrélation entre utilisateur, appareil, processus, demande
  et session. La [rotation de clé avec export HTTP](../../observability/strict.md)
  est vérifiée sur deux passerelles avec un appareil enrôlé et un droit
  temporaire. Reste à confirmer le processus par une source indépendante
  de `application_name` sur le poste, puis à qualifier le collecteur du site.
- [x] Définir la rétention et le masquage des littéraux SQL, commandes et
  données de terminal. Ne pas archiver les lignes de résultats. Produire
  un rapport signé des contrôles et expliciter ce qu'il permet de vérifier.

**Validation.** Simuler disque plein, arrêt brutal et indisponibilité S3.
En mode strict, aucune instruction soumise à l'audit préalable ne part si
l'écriture locale échoue. En mode asynchrone, toute perte détectée est signalée.
Mesurer le surcoût des deux modes et vérifier des archives de référence.

## Lot 4 — Déléguer des droits limités

- [x] **CI et services.** Accepter les identités OIDC de GitHub Actions,
  GitLab CI et comptes de service Kubernetes. Vérifier les attributs attendus
  du dépôt, de la branche et de l'environnement. Émettre un accès court lié
  au job, utilisable avec `pyle run`, et tracer dépôt, commit et exécution.
- [ ] Qualifier les profils de jobs avec les trois fournisseurs réels.
- [x] **Agents IA.** Dériver du login humain un certificat plus court pour
  une seule cible PostgreSQL et un rôle permanent de lecture. Vérifier la
  portée côté serveur, tracer le parent et le numéro de certificat délégué
  et propager le verrou du parent. Le nom d’application reste déclaratif.
- [x] Ajouter un registre indépendant de l’audit. Révoquer un certificat
  par numéro de série et vérifier sa portée sur plusieurs passerelles.
  La migration 15 exige de renouveler les anciens certificats délégués.
- [ ] Qualifier la délégation de service et le parcours MCP.
- [ ] **Postes.** Relier cette délégation à l'[agent local](../../usage/agent.md),
  aux exécutables autorisés, au TPM, aux certificats MDM, à la quarantaine
  et aux confirmations Touch ID ou Windows Hello selon la plateforme.
  Documenter les limites si un programme peut réutiliser le login principal.
- [x] Observer puis soumettre à approbation un rôle PostgreSQL associé à
  une procédure sans arguments. Contrôler le sujet, la cible, le rôle et la
  durée avant chaque `CALL pyle_actions.<rôle>()`. L’accord reste réutilisable
  jusqu’à son expiration. En mode obligatoire, refuser les trames préparées,
  multiples ou ambiguës sur ce rôle.
- [ ] Étendre les règles aux autres opérations SQL. Étudier les rôles
  individuels et la RLS. Préciser les limites des protocoles opaques et
  conserver les privilèges du moteur comme limite effective.

**Validation.** Un agent peut décrire un schéma et lire en recette, demander
un accès temporaire, mais ne peut ni l'approuver ni effectuer une écriture
permise à son parent. L'audit distingue les deux acteurs. Vérifier ce scénario
avec un vrai client MCP et un job CI réel avant d'annoncer leur compatibilité.

## Lot 5 — Étendre le déploiement aux réseaux privés

- [x] Prototyper un worker facultatif qui ouvre une connexion sortante vers
  `pyled`. Garder le trajet direct existant. Définir l'enrôlement, la rotation,
  la révocation, la sélection des cibles, la portée des secrets et l'audit.
- [x] Tester la perte et la reconnexion du worker sur boucle locale,
  sauvegarder et restaurer la base d’état avant et après migration.
- [ ] Tester plusieurs réseaux, la bascule de la base et les mises à jour
  progressives. Compléter les [exercices de reprise](../../deploy/resilience.md)
  par 72 h d’endurance et 10 000 sessions. L’option manuelle `full_capacity`
  du workflow `quality` prépare la mesure de capacité sur Linux.
- [x] Évaluer Helm et Terraform en complément de Docker et Swarm. Distinguer
  dans la matrice de validation les simulateurs, les déploiements réels,
  les fournisseurs OIDC et les services cloud effectivement essayés.

**Validation.** Joindre deux réseaux sans ouverture entrante côté cible.
Vérifier l'isolation, la révocation et la continuité de la piste d'audit
après reconnexion. Publier les capacités mesurées et les conditions du test.

## Lot 6 — Gouvernance et nouveaux protocoles

- [x] **Console.** Garder la lecture seule par défaut. Ajouter par permission
  les demandes et approbations, l'arrêt de session, la relecture des
  segments archivés, la recherche d'audit, le tableau de bord des sessions
  et les ressources visibles via l’API commune à la CLI.
- [x] Séparer les permissions de simulation pour un tiers et de suivi SSH.
  Afficher les 16 derniers Kio de sortie masquée des sessions enregistrées
  sur la passerelle locale, avec rafraîchissement toutes les deux secondes.
- [x] Ajouter le module `integrations/terraform` pour contrôler l’empreinte
  d’une politique approuvée et rejouer ses tests hors ligne. Vérifier dans
  OpenTofu l’application et le refus d’une modification non approuvée.
- [ ] Découvrir les ressources automatiquement. L’inventaire actuel reflète
  la configuration de la passerelle.
- [x] **Gouvernance.** Prévoir des revues périodiques des droits et un accès
  d'urgence motivé, limité dans le temps, signalé et revu après usage.
  Soumettre les élargissements de droits à une revue de leur impact.
  Le dispositif repose sur un rôle temporaire avec approbateur, des alertes
  à configurer et les contrôles hors ligne `policy review` et
  `policy diff --require-review`. Le site doit organiser les revues et
  protéger le registre.
- [x] Vérifier [MySQL 8.0](../../usage/compatibility.md#mysql-80) avec TLS,
  `caching_sha2_password`, SQLx, le SDK et la CLI sur un serveur MySQL.
- [ ] **Compatibilité.** Prioriser Redis/Valkey, puis
  Kubernetes. Réévaluer l'inspection de ClickHouse Native avec la
  [feuille de route multi-moteur](multi-engines.md). Selon la demande,
  étudier MongoDB, OpenSearch/Elasticsearch, Kafka, RabbitMQ, les applications
  HTTP internes et le TCP générique.

**Validation.** Pour chaque action, tester le refus côté serveur et son audit.
Pour chaque protocole, publier les clients vérifiés, les opérations observables,
les limites de révocation et le comportement en cas de panne. Un tunnel TCP
ne garantit pas l'inspection des opérations applicatives.

## Avant de déclarer une version prête pour la production

Mettre à jour le [modèle de sécurité](../security.md) à chaque nouvelle
frontière de confiance. Faire relire les changements sensibles de manière
indépendante. Vérifier sur un environnement représentatif la publication
signée, l'installation, la restauration et le retour arrière. Joindre les
rapports de test et les limites connues aux notes de version.

## Références de conception

La comparaison avec Limen porte sur la [révision 23fa7b1](https://github.com/limen-dev/limen/tree/23fa7b174d90937ba3387d117c2e3bf88fef67c5).
Les exemples utiles concernent le [masquage des secrets](https://github.com/limen-dev/limen/blob/23fa7b174d90937ba3387d117c2e3bf88fef67c5/crates/limen-core/src/secret.rs),
les [tests de politiques](https://github.com/limen-dev/limen/blob/23fa7b174d90937ba3387d117c2e3bf88fef67c5/crates/limen-policy/src/workflow_tests.rs),
la [simulation de pannes](https://github.com/limen-dev/limen/blob/23fa7b174d90937ba3387d117c2e3bf88fef67c5/crates/limen-testkit/src/toggle_proxy.rs)
et la [vérification de l'audit](https://github.com/limen-dev/limen/blob/23fa7b174d90937ba3387d117c2e3bf88fef67c5/docs/runbooks/audit-verify.md).
Les [chantiers internes](internal.md) et les guides d'exploitation complètent ce plan.
