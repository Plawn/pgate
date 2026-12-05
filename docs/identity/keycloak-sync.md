# Suivre Keycloak entre deux connexions

Un certificat pgate est une photographie : qui était l'utilisateur, et dans
quels groupes, au moment du `pgate login`. Sans rien d'autre, un compte
désactivé dans Keycloak ou sorti d'un groupe garde ce que dit la photographie
jusqu'à son expiration (8 h par défaut).

`pgated` interroge donc Keycloak à intervalle régulier et applique ce qu'il
répond. Keycloak est une implémentation de l'interface `Directory`
(`crates/pgate-proxy/src/directory_sync`) : ce qui est fait d'une réponse ne
dépend pas de sa source, et un annuaire peut aussi prévenir `pgated` au lieu
d'être interrogé ([Webhook de l'annuaire](sync-webhook.md)).


| Dans Keycloak | Effet dans pgate | Délai |
|---|---|---|
| Compte désactivé ou supprimé | identité **verrouillée** : plus de certificat, plus de connexion, sessions fermées ([Révocation](../access/revocation.md)) | ≤ `interval_secs` + quelques secondes |
| Compte réactivé | le verrou posé par la synchronisation est levé (jamais celui d'un administrateur) | idem |
| Utilisateur sorti d'un groupe | le groupe est **retiré** : les sessions qui ne tenaient que par lui sont fermées, les certificats déjà émis ne sont plus crus sur ce groupe | idem |

Avec les valeurs par défaut (`interval_secs: 30`), un changement est appliqué
en moins de 40 s sur toutes les instances ; l'objectif est « moins de 2 min ».

## Qui est interrogé

Seulement les identités qui ont quelque chose à perdre :

- celles qui détiennent un certificat non expiré (notées à l'émission, et à
  chaque présentation du certificat sur le port PostgreSQL) ;
- celles qui ont une session ouverte ;
- celles que la synchronisation a verrouillées, pour voir leur retour.

Le realm n'est jamais parcouru : le coût suit le nombre de personnes actives
sur pgate, pas la taille de l'annuaire. Chaque identité coûte deux requêtes
par cycle (`GET users/{id}`, `GET users/{id}/groups`), faites l'une après
l'autre. Un `404` sur la première en coûte une troisième, `GET users/count` :
« compte supprimé » n'est cru que d'un realm qui répond.

Avec plusieurs instances, **une seule** interroge Keycloak à la fois : elle
tient un bail dans la base d'état (`pgate_leases`), renouvelé à chaque cycle.
Si elle disparaît, une autre prend le relais au plus trois intervalles après
son dernier cycle (90 s par défaut). Ce qu'elle décide — verrou ou retrait —
est écrit dans la base d'état et annoncé par `NOTIFY` : les autres instances
ferment leurs sessions dans la seconde, au pire au bout de `resync_secs`.

## Sortie d'un groupe

Une session est ouverte parce qu'une règle de la politique l'a permise ;
`pgated` retient les groupes de l'utilisateur qui la permettaient. Quand
Keycloak ne confirme plus l'un d'eux :

- une session qu'un **autre** de ses groupes permet encore continue ;
- une session qui ne tenait que par lui reçoit
  `FATAL 57P01 your access to this database was withdrawn`,
  `DETAIL: You are no longer a member of: <groupes>.` ;
- le certificat, lui, nomme toujours le groupe : il n'est plus cru sur ce
  point. Une nouvelle connexion est autorisée comme si le groupe n'y figurait
  pas, et le refus éventuel rappelle pourquoi ;
- `pgate db ls` n'a pas besoin du retrait : il lit les groupes de l'access
  token, qui a au plus 5 min.

Le retrait vaut pour les certificats émis **avant** lui. Si l'utilisateur
retrouve le groupe, un `pgate login` suffit : le nouveau certificat est
postérieur au retrait, et Keycloak s'en est porté garant à nouveau.

Un retrait n'est pas un verrou : l'identité reste libre, ses autres accès ne
bougent pas.

## Si Keycloak ne répond pas

**Rien n'est décidé.** Un cycle qui ne peut pas aller au bout ne verrouille
personne et ne ferme rien ; les sessions ouvertes continuent, les certificats
valides aussi. « Pas de réponse » n'est jamais lu comme « compte supprimé » :
un `404` n'est cru que si le realm répond par ailleurs (une URL d'admin fausse
répond `404` à tout).

C'est l'inverse de la base d'état, où `pgated` échoue fermé : couper toutes
les sessions de l'entreprise parce que le SSO redémarre serait pire que le mal.
La contrepartie est qu'**une panne de Keycloak suspend la révocation
automatique** — le verrou manuel (`pgate admin lock`) reste disponible, et les
certificats bornent toujours l'exposition. D'où l'alerte.

### Métriques et alerte

Exposées sur `/metrics` quand la synchronisation est configurée :

| Métrique | Sens |
|---|---|
| `pgate_directory_sync_up` | `0` si le dernier cycle de cette instance a échoué, `1` sinon (y compris quand une autre instance tient le bail). Un bail qui n'a pas pu être pris (base d'état injoignable) saute le cycle avec un avertissement, sans toucher à cette métrique ni à la suivante |
| `pgate_directory_sync_failures_total` | cycles interrompus |
| `pgate_directory_sync_last_success_timestamp_seconds` | fin du dernier cycle complet de cette instance ; `0` : aucun |

Alerte conseillée, sur l'ensemble des instances (une seule tient le bail) :

```promql
time() - max(pgate_directory_sync_last_success_timestamp_seconds) > 120
```

Dans les logs : une erreur `cannot follow Keycloak: …` au premier échec (pas à
chaque cycle), `Keycloak is followed again` au retour.

## Configuration

### Keycloak

Un client confidentiel dont le compte de service lit les utilisateurs et leurs
groupes, rien d'autre. Dans le realm :

1. *Clients → Create* : ID `pgate-sync`, *Client authentication* activé, tous
   les flows décochés sauf **Service accounts roles**.
2. Onglet *Credentials* : copier le *Client secret*.
3. Onglet *Service accounts roles → Assign role* → filtrer par client →
   `realm-management` **`view-users`**. C'est le seul rôle nécessaire ; ne pas
   donner `manage-users` ni `realm-admin`.
4. *Client scopes → pgate-sync-dedicated → Scope* : désactiver *Full scope
   allowed*, puis *Assign role* → `realm-management view-users`.

Le realm de développement contient ce client (secret `pgate-sync-dev-secret`).

### `pgated` (`pgate.keycloak_sync`)

`client_id`, `client_secret` (`PGATE_KEYCLOAK_SYNC_SECRET` ; vide = Keycloak
n'est pas suivi), `interval_secs`, `timeout_secs` et `admin_url` : voir
[Configuration de référence](../deploy/configuration.md#pgatekeycloak_sync--suivi-de-keycloak).

## Audit

Sur `pgate::audit` :

- `identity_locked` avec `author = directory-sync` et `reason` =
  `disabled in Keycloak` ou `deleted from Keycloak` ; `identity_unlocked`
  (`sub`, `username`, `author`) au retour du compte ;
- `groups_withdrawn` (`sub`, `username`, `groups`, `author`) ;
- `session_withdrawn` pour chaque session fermée, puis `pg_session_end` avec
  `reason = membership_changed` ;
- `pg_access_denied` porte `withdrawn` quand le refus vient d'un groupe retiré.

Ces verrous apparaissent dans `pgate admin locks` (colonne `BY` :
`directory-sync`) et expirent seuls au bout de la durée d'un certificat : passé
ce délai plus aucun certificat antérieur n'existe, et Keycloak refuse lui-même
la connexion d'un compte désactivé.

## Limites connues

- **Le `sub` doit être l'identifiant Keycloak de l'utilisateur** (le
  comportement par défaut). Avec un mapper qui remplace `sub`, tous les
  utilisateurs paraîtraient supprimés : ne pas activer la synchronisation dans
  ce cas.
- **Access token encore valide.** Après un retrait, un access token émis avant
  (5 min de vie) nomme encore le groupe : un `pgate login` silencieux dans cet
  intervalle obtient un certificat qui le porte. Le cycle suivant le retire à
  nouveau ; la fenêtre est d'un intervalle, pendant au plus la durée de vie de
  l'access token. Un compte désactivé n'a pas cette fenêtre : il est verrouillé.
- **Un retrait par identité.** Deux retraits successifs s'additionnent et
  prennent la date du second : un certificat émis entre les deux perd aussi les
  groupes du premier jusqu'au prochain `pgate login`. Trop strict un moment,
  jamais trop laxiste.
- **Appartenances directes.** `users/{id}/groups` liste les groupes dont
  l'utilisateur est membre direct, comme le mapper du token ; les noms courts
  et les chemins complets sont tous deux reconnus.
- **Annuaire fédéré (LDAP).** `pgated` lit ce que Keycloak sait : un compte
  désactivé dans l'annuaire n'est vu qu'une fois répercuté dans Keycloak.
- **Le rôle `pgate-admin`** n'est pas concerné : il est lu dans l'access token à
  chaque appel de l'API, donc suivi à 5 min près sans synchronisation.
- Les requêtes sont séquentielles : un cycle dure environ
  2 × (identités actives) × (latence de Keycloak). Au-delà de quelques milliers
  d'identités actives, allonger `interval_secs`.
- 1000 groupes directs ou plus pour un utilisateur : le cycle échoue plutôt
  que de lire une liste tronquée.

## Alternative étudiée : certificats très courts

L'autre façon de suivre Keycloak est de ne plus avoir à le suivre : des
certificats de 5 à 15 min, renouvelés en silence par la CLI avec son refresh
token. Keycloak refuse le renouvellement d'un compte désactivé, et chaque
nouveau token porte les groupes du moment.

| | Synchronisation (retenue) | Certificats de 5–15 min |
|---|---|---|
| Délai de révocation | ≈ 30 s, réglable | la durée du certificat : 5 à 15 min, au-dessus de l'objectif de 2 min |
| Sessions ouvertes | fermées dès le changement, les autres ne sont pas touchées | le protocole PostgreSQL n'a aucun moyen de présenter un nouveau certificat en cours de session : soit **toutes** les sessions sont coupées à chaque expiration (requêtes longues, pools et `pg_dump` impossibles), soit elles survivent à leur certificat — et il n'y a plus de révocation pour elles, ce qui est précisément le besoin |
| Clients | rien à changer | un processus doit tourner en permanence sur le poste pour renouveler ; les outils qui lisent les fichiers de certificat (`pgate db env`, DBeaver) voient ces fichiers changer sous eux |
| Keycloak en panne | la révocation automatique est suspendue, le travail continue (jusqu'à 8 h) | plus personne ne se connecte au bout de 5–15 min |
| Privilèges | un compte de service en lecture sur les utilisateurs | aucun accès à l'API d'admin |
| Charge sur Keycloak | 2 requêtes par identité active et par cycle | 1 refresh par utilisateur et par durée de certificat |

Les certificats courts sont plus simples côté serveur et ne demandent aucun
privilège dans Keycloak, mais ils ne règlent pas le cas qui compte — la session
déjà ouverte — sans fermer aussi celles de tout le monde, et ils font de
Keycloak une dépendance de disponibilité à 5 minutes. La synchronisation est
donc retenue.

Les deux se combinent : réduire `pgate.ca.cert_ttl_secs` (1 à 2 h ;
`pgate login` renouvelle déjà sans navigateur tant que la session SSO vit)
réduit ce qu'une panne de Keycloak laisse passer. Les sessions restent bornées
par leur certificat : c'est aussi la durée maximale d'une session.
