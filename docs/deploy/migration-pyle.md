# Migrer de pgate à Pyle

Préparer un environnement de recette avec une copie de la base d’état et
des archives de lecture. Conserver le déploiement précédent, son trousseau,
ses clés et ses profils jusqu’à la fin des vérifications.

| Élément | Règle de transition |
|---|---|
| Programmes | Remplacer `pgated`, `pgate`, `pgate-agent` et `pgate-session` par `pyled`, `pyle`, `pyle-agent` et `pyle-session`. Mettre à jour les services et scripts. Aucun alias automatique. |
| Projet | À chaque niveau, la CLI cherche `.pyle.toml`, puis `.pgate.toml`. Le répertoire le plus proche l’emporte, jusqu’à la racine Git incluse. Un nouveau fichier invalide provoque une erreur. Renommer le fichier après mise à jour des clients. |
| Profil | `PYLE_HOME` prime sur `~/.pyle`. L’ancien répertoire et les entrées du trousseau `pgate` restent intacts. Refaire le login et, selon la politique, l’enrôlement du poste. |
| Serveur | Renommer la section YAML `pgate` en `pyle` et les variables `PGATE_*` en `PYLE_*`. Supprimer les anciennes clés du profil déployé. Ne pas modifier les variables `PG*` de libpq. |
| Base d’état | Conserver la même URL, les migrations SQL, les tables et les canaux `pgate_*`. Ne pas remplacer les chaînes dans les scripts SQL déjà appliqués. |
| Politiques du poste | Pour chaque source, le chemin Pyle prime sur l’ancien. Si le nouveau fichier est absent, l’ancien reste lu. Une erreur de lecture ou de validation bloque le client. Les préférences MDM macOS surchargent ensuite les champs de la politique locale. |

## Contrôler une distribution

Avant de calculer les empreintes, le workflow de publication lance
`python3 scripts/check-release.py dist "$GITHUB_REF_NAME"` sur les seuls
artefacts téléchargés. Il exige les archives `pyle-<tag>-<cible>` pour les
deux architectures Linux et macOS et pour Windows x86_64. Le contrôle
vérifie la présence de `pyle` et `pyle-agent`, ainsi que `pyle-session`
sur macOS et Windows. Il refuse les fichiers inattendus. Pour le paquet
universel macOS, il vérifie uniquement le nom et la présence de données.
La signature et la notarisation relèvent de la construction du paquet.

Exécuter `python3 scripts/test-release.py` pour vérifier le contrôle avec
des archives synthétiques. Avant diffusion, essayer une installation vierge
et une mise à jour sur chaque OS. Ces tests de nommage ne vérifient ni
la disponibilité d’une marque ni celle d’un nom sur un registre public.

## Ordre de bascule

1. Vérifier la configuration [OIDC](../identity/oidc-scim.md). Le nouveau
   serveur attend par défaut `pyle-api`, `pyle-cli` et `pyle-admin`.
   Renseigner explicitement les identifiants historiques si on garde le même
   fournisseur. Vérifier l’audience, les groupes, le rôle admin, le client
   console et les URI de retour. Garder les anciens clients actifs pour le repli.
2. Préparer les politiques locales dans `/etc/pyle/policy.json`,
   `/Library/Preferences/pyle/policy.json` ou
   `C:\Program Files\pyle\policy.json`. Déployer le domaine macOS
   `com.pyle.policy` et vérifier la reprise de `com.pgate.policy`.
   Reprendre **tous** les champs d’une source avant de remplacer son fichier.
   Les signatures d’exécutables utilisent le domaine `pyle-v1`. Refaire
   les signatures des nouveaux binaires avec [le script du dépôt](https://github.com/Plawn/pgate/blob/master/scripts/sign-executable.sh).
   Le workflow conserve le nom du secret GitHub `PGATE_SIGNING_KEY_URI`.
3. Déployer une instance de recette. Garder les CA existantes hors du dépôt
   et vérifier les empreintes des hôtes SSH. Prévoir des clés Ed25519 ou
   ECDSA pour SSH. La compilation exclut la fonctionnalité RSA de russh
   ([avis RustSec](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)).
   Un serveur limité à des clés d’hôte RSA doit être mis à jour en amont.
4. Mettre à jour la CLI, l’agent, les intégrations MCP, Claude Code et Hodl,
   les images, montages et alertes. Redémarrer les processus du poste pour
   relire la politique. Vérifier `pyle login --server URL`, `pyle doctor`,
   `pyle db ls`, une session, une demande et sa révocation sur deux instances.
   Vérifier aussi qu’un poste restreint conserve ses refus et qu’une ancienne
   session est lisible via `pyle admin replay --session ID`.
5. Drainer les anciennes instances avant la bascule. En cas d’échec, arrêter
   les nouvelles ouvertures, drainer Pyle et remettre en service les anciens
   binaires avec leurs profils et paramètres. Conserver les journaux créés
   entre-temps. Tester le retour sur la copie avant toute restauration en
   production, qui pourrait perdre des révocations récentes.

La migration additive 0014 ajoute la colonne facultative `delivery_id` et
son index. Conserver les 13 premières migrations à l’identique. Un ancien
serveur SQLx peut refuser une base portant une migration inconnue.
Répéter le retour arrière sur une copie avec le binaire visé et conserver
une sauvegarde antérieure à 0014 avant la bascule.

Le changement de nom du dépôt GitHub et la publication des paquets restent
des opérations distinctes. La recette multi-OS et le retour arrière complet
restent à qualifier avant diffusion.
