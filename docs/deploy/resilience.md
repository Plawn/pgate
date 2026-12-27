# Vérifier la capacité et la reprise

## Choisir le test

| Question | Test | Ce que mesure le résultat |
|---|---|---|
| Le relais préserve-t-il les connexions existantes quand il est plein ? | `relay_capacity` | Sessions mTLS simultanées, refus à la limite, intégrité des données et réouverture |
| Quel est le coût d’une requête SQL réelle ? | [Comparaison pgbench](../usage/compatibility.md) | PostgreSQL en direct et via pyled |
| Que se passe-t-il si un service tombe ? | `PYLE_RESILIENCE_TEST=1` | Comportement des deux instances, du client et de l’agent sur la pile Docker isolée |

Les trois exercices répondent à des questions différentes. Pour dimensionner
un déploiement, mesurer aussi les requêtes habituelles, le réseau et les
limites des bases cibles dans un environnement de recette.

## Mesurer le relais

Le test Rust utilise exclusivement la boucle locale et crée sa propre CA,
un certificat client éphémère et une cible qui parle le protocole PostgreSQL
au démarrage puis renvoie les octets reçus. Il utilise le gestionnaire de
sessions du proxy. La capacité configurée pour ce test est exactement celle
demandée. Le réglage de production reste inchangé.

```sh
PYLE_LOAD_SESSIONS=1000 PYLE_LOAD_WAVES=3 \
  cargo test --locked -p pyle-proxy --test relay_capacity \
  measure_local_relay -- --ignored --nocapture
```

| Variable | Défaut | Signification |
|---|---:|---|
| `PYLE_LOAD_SESSIONS` | 1000 | Nombre de sessions à maintenir en même temps, de 1 à 10 000 |
| `PYLE_LOAD_BATCH` | 32 | Ouvertures parallèles par lot, de 1 à 256 |
| `PYLE_LOAD_HOLD` | 2 | Durée du plateau en secondes, de 1 à 1 800 |
| `PYLE_LOAD_BLOCKS` | 1 | Blocs de 8 Kio envoyés par session, de 1 à 1 048 576 |
| `PYLE_LOAD_WAVES` | 1 | Nombre de cycles dans le même processus, de 1 à 10 000 |

Chaque cycle monte au plafond, exige le refus SQLSTATE `53300` de la connexion
suivante, puis contrôle chaque bloc à l’aller-retour. Il attend que les
compteurs de sessions et de relais reviennent à zéro. Une dernière connexion
doit réussir. Une erreur de transfert, un blocage ou une session qui reste
comptabilisée font échouer le test.

Pour transporter 2 Gio dans chaque sens, utiliser 32 sessions avec 8 192 blocs.
Pour un essai d’endurance, 144 cycles de 1 800 secondes représentent au moins
72 heures de plateau cumulé. Le certificat est renouvelé à chaque cycle.
Prévoir environ quatre descripteurs de socket et deux ports éphémères par
session, plus une marge pour le système et les connexions en fin de vie.
Utiliser une machine dédiée pour les gros volumes et augmenter la charge
progressivement.

Le workflow `quality` exécute trois vagues de 1 000 sessions chaque semaine.
Pour demander une vague de 10 000 sessions sur Linux, lancer manuellement
le workflow avec `full_capacity` coché. Le job ajuste sa limite souple de
descripteurs pour ce processus. Conserver les mesures et la configuration
du runner avec le résultat.

Chaque ligne JSON de résultat donne les percentiles p50, p95, p99 et le
maximum en microsecondes pour l’ouverture jusqu’à `ReadyForQuery`
(`connect_us`) et le premier aller-retour (`first_echo_us`). Le temps de
montée et celui du transfert sont en millisecondes. Les champs
`rss_full_kib` et `rss_after_kib` donnent la mémoire résidente au plateau
et après récupération, si disponible. Ces mesures englobent le générateur,
le relais et la cible dans un seul processus. Comparer les cycles à matériel,
version de Rust et profil de compilation identiques.

## Simuler des pannes

```sh
GATEWAY_TEST=1 PYLE_RESILIENCE_TEST=1 bash tests/e2e/engines.sh
```

Le script démarre ses propres conteneurs Docker, deux processus pyled et
un répertoire client temporaire. Préparer la console comme pour le
[développement local](quickstart.md) et utiliser un moteur Docker qui
autorise la suspension de conteneurs. Les contrôles portent sur les
services créés par ce test uniquement.

1. Suspendre Keycloak. Vérifier `/healthz` en 200, `/readyz` en 503 et
   l’identification de la panne par `pyle doctor`. Exécuter une requête
   avec le certificat de l’agent, puis attendre la reprise de Keycloak.
2. Suspendre le PostgreSQL d’état, séparé du PostgreSQL cible. Après les
   cinq secondes de fraîcheur configurées pour le test, exiger un refus
   `57P03`. Reprendre le service et vérifier une nouvelle requête.
3. Arrêter la seconde instance. Vérifier que le client qui l’utilise
   directement signale une erreur et que la première traite toujours les
   requêtes. Redémarrer la seconde avec sa configuration initiale et vérifier
   que le même agent peut ouvrir une nouvelle connexion.

Une connexion SQL interrompue ne reprend pas une transaction en cours.
Le test utilise deux adresses distinctes. En production, valider séparément
la bascule du répartiteur et le comportement des pools de connexions.

## Rejouer la migration de pgate et le retour arrière

Sur la pile Compose locale avec `postgres-state` sur le port 5442, lancer
`python3 scripts/state-recovery.py`. Le script compare les treize premières
migrations à leurs empreintes au commit `52c8ff1`, prépare une base
synthétique et effectue une sauvegarde avant migration. Il ouvre la base
avec le code de production de Pyle, vérifie la déduplication après reprise,
puis restaure les sauvegardes avant et après migration dans deux autres
bases neuves. Il vérifie la version, un verrou et les événements d'audit
avant de supprimer ses bases temporaires.

Pour vérifier également le redémarrage, utiliser un binaire historique de
confiance et un clone contenant le commit `52c8ff1`. Préparer les certificats
de développement avec `dev/gen-certs.sh` et démarrer Keycloak sur la pile
locale. Les ports 18081 et 16433 doivent être libres.

```sh
PGATE_LEGACY_BIN=/chemin/vers/pgated python3 scripts/state-recovery.py
```

Le test a réussi avec un binaire local `pgated 0.1.3`. Le script utilise la
configuration de développement historique adaptée aux certificats et au
realm de test. Il vérifie la réponse de `/readyz`, une connexion effective
à la base restaurée et les données de référence. La CI standard effectue
uniquement le contrôle de schéma et de données.

Un retour sur la sauvegarde initiale perd les changements postérieurs à la
copie. En production, geler les écritures, contrôler les verrous et
réconcilier la piste d'audit avant de rouvrir le service.

## Périmètre des essais locaux

| Composant | Exercice | Limite |
|---|---|---|
| Contrôle d'accès | Vrai Keycloak de développement, Chrome et certificats de test | Les profils de jobs GitHub, GitLab et Kubernetes utilisent des claims synthétiques. |
| Bases | PostgreSQL, ClickHouse HTTP et Native, Apache Doris et MySQL 8.0 dans Docker | `mysql_live` utilise Doris. [MySQL 8.0](../usage/compatibility.md#mysql-80) a sa propre suite. Redis reste à qualifier. |
| Stockage | PostgreSQL, archivage sur MinIO, sauvegardes et restaurations locales | Pas de bascule d'un cluster géré ni de validation d'un compte AWS. |
| SSH | OpenSSH système et client Rust vers le bastion, cibles russh simulée et OpenSSH dans Docker | [Matrice SSH](../usage/ssh.md). Le test OpenSSH relit les segments stockés sur MinIO. |
| Worker | Perte, reconnexion et refus d'une autre identité sur boucle locale | Pas de traversée de deux réseaux physiques. |
| Charge | Trois vagues de 1 000 connexions simultanées, maintien de deux secondes | Cible d'écho locale. Aucune extrapolation à 10 000 sessions ou 72 heures. |

Sur macOS, en profil de test Rust avec quatre threads Tokio et des lots de
32 ouvertures, les trois vagues de 1 000 sessions ont atteint leur capacité
en 130 à 155 ms. Le 95ᵉ percentile de la durée d’ouverture était compris
entre 4,26 et 4,88 ms. À chaque vague, le relais a refusé la connexion
supplémentaire avec `53300`, transmis 8 Kio dans chaque sens par session
et accepté une reconnexion après libération des places.
