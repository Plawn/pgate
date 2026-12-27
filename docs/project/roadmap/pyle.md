# Pyle — feuille de route technique et produit

Plan du 27 décembre 2026 établi sur `52c8ff1`. Le dépôt utilise désormais
**Pyle** (πύλη, porte). Les cases cochées correspondent à des critères vérifiés.
Une ligne qui regroupe plusieurs livrables reste ouverte tant qu’il en manque.

## État de l’implémentation

| Lot | Livré et testé localement | Prochaine vérification ou limite |
|---|---|---|
| 1. Qualité | Inventaire des 40 tests d’intégration du proxy, contrôles de dépendances, actions épinglées, masquage des secrets serveur, tests SSO Chrome avec Keycloak, [référence Clap](../../reference/cli.md) et [migration Pyle](../../deploy/migration-pyle.md). | Étendre les fixtures communes, les contrôles de secrets côté client et les contrats de schéma. Tester l’installation signée et le retour arrière sur chaque OS. |
| 2. Politiques et SSH | Évaluateurs SQL et SSH, tests génératifs, [simulation, diff, rejeu et explication](../../access/policy-review.md). [Client OpenSSH réel](../../usage/ssh.md) avec cible simulée. | Le rejeu se limite aux ouvertures PostgreSQL et signale les historiques incomplets. Observation en ligne, serveur OpenSSH réel et rejeu terminal à qualifier. |
| 3. Audit | [Reçus PostgreSQL signés](../../observability/strict.md) avant transfert, vérification hors ligne, coupure réseau, reprise sur nouvelle session, budget épuisé et détection de reçus modifiés ou manquants. | La [file de la base d’état](../../observability/audit.md) reprend après redémarrage avec déduplication et métriques. Rapport de contrôle signé et masquage disponibles. Transfert des reçus vers S3, panne de volume réelle et coût à mesurer. |
| 4 à 6 | Les droits et parcours existants restent en place. | Délégation CI et agents, worker réseau, gouvernance et protocoles additionnels à implémenter. |

### Résultats locaux sur macOS

- Le workspace Rust compte 564 tests réussis et 45 ignorés au passage
  standard. Les 40 tests d’intégration réservés du proxy sont passés
  séparément, ainsi que le test de consommation concurrente du challenge.
  Les deux cibles Rust du serveur compilent ce dernier test à partir de la
  même source. Les essais du trousseau réel et de la Secure Enclave restent
  hors de cette exécution.
- Les 9 tests Bun et la construction de la console passent. Chrome vérifie
  les réponses 403 et 200 des comptes de démonstration via Keycloak,
  le contraste à la connexion et la navigation au clavier vers l’audit.
- Les 13 migrations SQL sont identiques à celles du commit initial.
  Une sauvegarde de la base de test a été restaurée dans une base séparée.
  Le test de lecture des sessions depuis deux instances y passe.
  Cette vérification ne couvre pas le retour à l’ancien binaire.
- Formatage, Clippy, compilation du moniteur Swift, construction mdBook,
  actionlint, ShellCheck, Gitleaks, cargo-deny et cargo-audit vérifiés.
  Deux avertissements de maintenance restent suivis. La CI hébergée et
  la publication signée n’ont pas été exécutées.

### Reproduire les contrôles

- `cargo test --workspace --locked` exécute les tests ordinaires. La liste
  des 40 tests réservés aux environnements externes se contrôle avec
  `python3 scripts/integration-tests.py inventory`. Les tests du trousseau,
  du matériel et de consommation concurrente d’un challenge sont distincts.
- Sur la pile de développement dédiée, utiliser `python3 scripts/integration-tests.py compose`
  puis `python3 scripts/console-e2e.py`. Construire la console avant le serveur.
  Les groupes `engines` et `devices` sont lancés par les scripts de bout en bout
  avec leurs services dédiés. Le job de capacité est planifié et manuel.
- Essai de capacité local limité à deux vagues de 32 connexions. Les cibles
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

Commencer par **recenser et exécuter les tests ignorés**, **introduire un type
pour les secrets**, puis **figer le comportement SQL et SSH avant extraction**.
P0 à P2 indiquent l'ordre proposé, sans engagement de calendrier.

## Ce qu'il faut préserver

- Un seul binaire serveur suffit sur un réseau simple. Conserver r2e pour
  l'intégration, le SDK Rust indépendant de la CLI et la console SolidJS.
- Conserver les noms métier validés, les états explicites par enum et les
  modules courts. Découper par responsabilité les gros fichiers SCIM, SIEM,
  KMS et SSH quand on les modifie. Isoler ces déplacements dans des commits dédiés.
- Maintenir les [clients PostgreSQL](../../usage/compatibility.md), les deux
  modes ClickHouse et Apache Doris. Le protocole MySQL de Doris ne suffit pas
  à déclarer MySQL généraliste compatible. ClickHouse Native ne décode pas le SQL.
- Garder le [fichier projet](../../usage/project-file.md), les tunnels
  [multi-bases de `run`](../../usage/cli-run.md), le SDK, Hodl, le
  [serveur MCP](../../usage/mcp.md) et le plugin Claude Code dans les tests de bout en bout.
- Préserver OIDC, SCIM, les certificats courts, l'authentification renforcée
  par cible, la révocation distribuée, les approbations temporaires et les
  modes TLS hybrides existants.

## Lot 1 — Rendre les régressions visibles

### 1.1. Tests d'intégration et pannes

- [x] Affecter chaque test ignoré à un environnement et à un job explicites.
  Au point de départ, `crates/pgate-proxy/tests` en contient 40. Les scripts ciblent
  déjà les trois tests moteurs et celui des appareils. Parmi les 36 autres,
  35 demandent la pile Docker et un mesure la capacité du relais.
- [x] Exécuter les 35 tests sur une pile isolée avec PostgreSQL, psql,
  Keycloak et MinIO. Isoler les données des suites qui partagent des verrous
  ou modifient l'annuaire. Réserver la charge à un job dédié. Suivre séparément
  les tests du client, du TPM et ceux propres à chaque OS.
- [x] Publier la liste des tests attendus, exécutés, ignorés et en échec.
  Faire échouer le job si un test obligatoire disparaît ou si son prérequis manque.
- [ ] Extraire dans `pyle-testkit` les fixtures réellement communes à la CLI,
  au SDK et au proxy. Mutualiser identités, certificats, OIDC, faux PostgreSQL,
  S3 et SSH. Ajouter un relais TCP de test capable de couper les connexions
  actives, de refuser les suivantes puis de rétablir le trafic.

**Validation.** Simuler une coupure pendant une session, vérifier la décision
et la reprise sans temporisation arbitraire. Montrer qu'un prérequis absent
fait échouer le job prévu. Conserver le rapport des pilotes SQL réels.

### 1.2. Secrets, dépendances et conventions Rust

- [ ] Évaluer `secrecy::SecretString` et `zeroize`. Migrer les mots de passe,
  jetons, secrets OIDC et webhooks, URL sensibles et clés PEM en mémoire.
  Distinguer une clé de son chemin. Rendre l'accès explicite et éviter la
  sérialisation implicite. Garder les formats réseau et disque nécessaires
  dans des types dédiés.
- [ ] Remplacer progressivement les masquages manuels de `Debug` par ces types.
  Tester avec des valeurs sentinelles les erreurs, logs, sorties CLI et JSON.
  Documenter les copies qui échappent à l'effacement en mémoire.
- [x] Ajouter `cargo deny`, `cargo audit`, Gitleaks, actionlint et ShellCheck.
  Épingler les outils et actions de CI. Documenter les choix de dépendances,
  sources et licences. Pour chaque exception, prévoir une justification,
  une condition de retrait et une date de réexamen.
- [ ] Garder `unsafe_code = "forbid"`. Introduire par crate les contrôles
  Clippy sur `unwrap`, `dbg!`, `todo!`, les sorties standard et les règles
  `pedantic` pertinentes. Autoriser les exceptions locales motivées dans les tests.
  Activer le contrôle des implémentations de `Debug` après la migration des secrets.

**Validation.** Les tests de masquage passent avec des secrets imbriqués.
Les contrôles bloquent une régression sur une fixture de test et la CI reste
verte sans désactiver globalement une catégorie d'avertissements.

### 1.3. Contrats, documentation et interfaces

- [ ] Générer la référence CLI depuis Clap et faire vérifier sa fraîcheur en CI.
  Conserver les guides manuels. Évaluer `schemars` pour la configuration et
  tester les valeurs par défaut et désérialisations personnalisées contre le schéma.
- [ ] Comparer les contrats de l'API HTTP, des sorties JSON, du MCP et des
  enregistrements à des exemples versionnés. Versionner l'enveloppe d'audit.
  Relire les anciennes sessions et expliciter toute rupture de compatibilité.
- [ ] Centraliser le rendu CLI, garder stdout exploitable par les scripts et
  les diagnostics sur stderr. Tester les codes de sortie, les flux redirigés,
  `NO_COLOR` et les erreurs qui indiquent la prochaine action.
- [x] Ajouter des tests navigateur de la console avec SSO, visibilité selon
  les rôles, navigation clavier et contraste. Vérifier les refus côté API.

**Validation.** Un changement de drapeau CLI ou de champ obligatoire produit
un diff exploitable en CI. Les exemples publiés se chargent avec le vrai parseur.

### 1.4. Passer de pgate à Pyle

- [ ] Renommer les crates et les binaires, y compris les ajouts SSH. Mettre
  à jour les références à `pyle`, `pyled`,
  `pyle-agent`, `pyle-session`, la console, les intégrations, les images,
  les tableaux de bord, les installateurs et les exemples. Vérifier les noms
  de distribution avant publication. Garder les URL du dépôt actif jusqu'à sa migration.
- [x] Publier le passage de `.pgate.toml`, `~/.pgate`, `PGATE_*` et de la
  section YAML `pgate` vers leurs équivalents Pyle. Définir la priorité
  en cas de doublon. Prévoir la migration des politiques MDM, du trousseau,
  des signatures, des clients OIDC et des intégrations avant le déploiement.
- [x] Couvrir les deux régressions observées dans l'essai de renommage.
  Calculer la place du nom du client MCP à partir de la limite de 63 octets
  et du préfixe réel. Réserver séparément les variables `PG*` de libpq et
  `PYLE_*` dans les noms de variables injectées par `run`.
- [ ] Préserver les migrations SQL déjà appliquées, les tables et les canaux
  de notification existants. Vérifier la lecture des archives et le retour
  arrière sur une copie de la base d'état.

**Validation.** Tester installation vierge et mise à jour sur Linux, macOS
et Windows. Vérifier qu'un poste administré conserve ses restrictions,
qu'une reconnexion fonctionne et que la révocation atteint toutes les instances.

## Lot 2 — Partager les décisions entre SQL et SSH

### 2.1. Extraire `pyle-policy`

- [ ] Capturer les décisions actuelles de `policy/decide.rs` et de
  `ssh/policy.rs`. Couvrir les rôles implicites, les groupes multiples,
  les demandes en attente, l'expiration et les restrictions de redirection.
- [x] Isoler un évaluateur sans réseau, SQLx, Tokio ni r2e. Lui fournir
  l'identité, la cible typée, les règles, les droits temporaires et l'heure.
  Garder les contraintes de chaque protocole dans des modules distincts.
  Laisser le chargement, le stockage et le rechargement dans le serveur.
- [ ] Distinguer accord, demande possible et refus. Produire les motifs à
  partir du même calcul. Limiter les explications visibles selon les droits
  pour éviter de révéler les ressources cachées.
- [ ] Proposer `pyle explain`, `doctor`, `policy test`, `who-can` et `what-can`.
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
- [ ] Qualifier le bastion intégré dans `52c8ff1`. Compléter le test du
  relais simulé par un parcours OpenSSH réel avec certificats courts, shell,
  commande distante, contrôle de l'hôte, redirection autorisée ou refusée,
  révocation en direct et rejeu asciinema. Documenter la rotation des CA,
  la configuration SSH générée et la compatibilité SCP, rsync et Git.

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
- [ ] Signer et chaîner les lots avec des mécanismes éprouvés. Ajouter
  `pyle audit verify` pour contrôler les signatures, l'ordre et les lacunes.
  Maintenir S3 Object Lock, la rotation des clés, les exports SIEM et la
  corrélation entre utilisateur, appareil, processus, demande et session.
- [x] Définir la rétention et le masquage des littéraux SQL, commandes et
  données de terminal. Ne pas archiver les lignes de résultats. Produire
  un rapport signé des contrôles et expliciter ce qu'il permet de vérifier.

**Validation.** Simuler disque plein, arrêt brutal et indisponibilité S3.
En mode strict, aucune instruction soumise à l'audit préalable ne part si
l'écriture locale échoue. En mode asynchrone, toute perte détectée est signalée.
Mesurer le surcoût des deux modes et vérifier des archives de référence.

## Lot 4 — Déléguer des droits limités

- [ ] **CI et services.** Accepter les identités OIDC de GitHub Actions,
  GitLab CI et comptes de service Kubernetes. Vérifier les attributs attendus
  du dépôt, de la branche et de l'environnement. Émettre un accès court lié
  au job, utilisable avec `pyle run`, et tracer dépôt, commit et exécution.
- [ ] **Agents IA.** Dériver une session plus courte du login d'une personne
  ou d'un service. Inscrire la délégation côté serveur. Un nom d'application
  déclaré par le client reste informatif. Restreindre les cibles et rôles,
  journaliser les deux identités et révoquer les sessions dérivées avec le parent.
- [ ] **Postes.** Relier cette délégation à l'[agent local](../../usage/agent.md),
  aux exécutables autorisés, au TPM, aux certificats MDM, à la quarantaine
  et aux confirmations Touch ID ou Windows Hello selon la plateforme.
  Documenter les limites si un programme peut réutiliser le login principal.
- [ ] **SQL après la v1.** Définir les règles par utilisateur et par opération,
  d'abord en observation. Couvrir les requêtes préparées, les opérations
  ambiguës et les protocoles opaques. Conserver les privilèges du moteur
  comme limite effective. Étudier les rôles individuels et la RLS si nécessaire.
  Pour les opérations sensibles, lier l'approbation à la cible, à l'identité,
  à l'action et à une durée. Revérifier les droits au moment de l'exécution.

**Validation.** Un agent peut décrire un schéma et lire en recette, demander
un accès temporaire, mais ne peut ni l'approuver ni effectuer une écriture
permise à son parent. L'audit distingue les deux acteurs. Vérifier ce scénario
avec un vrai client MCP et un job CI réel avant d'annoncer leur compatibilité.

## Lot 5 — Étendre le déploiement aux réseaux privés

- [ ] Prototyper un worker facultatif qui ouvre une connexion sortante vers
  `pyled`. Garder le trajet direct existant. Définir l'enrôlement, la rotation,
  la révocation, la sélection des cibles, la portée des secrets et l'audit.
- [ ] Tester plusieurs réseaux, la perte d'un worker, la bascule de la base
  d'état, la sauvegarde, la restauration et les mises à jour progressives.
  Compléter les [exercices de reprise](../../deploy/resilience.md) par les
  objectifs internes de 72 h d'endurance et de montée à 10 000 sessions.
- [ ] Évaluer Helm et Terraform en complément de Docker et Swarm. Distinguer
  dans la matrice de validation les simulateurs, les déploiements réels,
  les fournisseurs OIDC et les services cloud effectivement essayés.

**Validation.** Joindre deux réseaux sans ouverture entrante côté cible.
Vérifier l'isolation, la révocation et la continuité de la piste d'audit
après reconnexion. Publier les capacités mesurées et les conditions du test.

## Lot 6 — Gouvernance et nouveaux protocoles

- [ ] **Console.** Garder la lecture seule par défaut. Ajouter par permission
  les demandes et approbations, l'arrêt de session, le suivi SSH en direct,
  le rejeu, la recherche d'audit, le simulateur, les tableaux de bord et
  l'inventaire des ressources découvertes. Partager l'API avec la CLI et Terraform.
- [ ] **Gouvernance.** Prévoir des revues périodiques des droits et un accès
  d'urgence motivé, limité dans le temps, signalé et revu après usage.
  Soumettre les élargissements de droits à une revue de leur impact.
- [ ] **Compatibilité.** Prioriser MySQL généraliste et Redis/Valkey, puis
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
