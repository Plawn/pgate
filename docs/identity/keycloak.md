# Keycloak : configuration attendue par pgate

pgate délègue toute l'authentification à Keycloak. Ce document décrit la
configuration dont `pgated` et la CLI dépendent, ce que contiennent les tokens,
et comment la reproduire sur un Keycloak de production.

La référence exécutable est le realm de développement
[`dev/keycloak/pgate-realm.json`](https://github.com/Plawn/pgate/blob/master/dev/keycloak/pgate-realm.json), importé
automatiquement par `docker compose up` (Keycloak 26.4).

## Vue d'ensemble

| Objet | Nom | Rôle |
|---|---|---|
| Realm | `pgate` en dev ; en prod, le realm de l'entreprise | |
| Client | `pgate-cli` | client **public** natif : c'est lui qui connecte l'utilisateur |
| Client | `pgate-api` | **resource server** (bearer-only) : audience des tokens, porte les rôles |
| Client | `pgate-console` | client **public** de la [console web](../observability/console.md), dans le navigateur ; ses jetons ne peuvent que lire |
| Client | `pgate-sync` | client **confidentiel** de `pgated` : son compte de service lit les utilisateurs et leurs groupes ([Suivi de Keycloak](keycloak-sync.md)) |
| Rôle client | `pgate-api` / `pgate-admin` | commandes d'administration |
| Groupes | `db-app-read`, `db-app-write`, … | entrées de la politique *groupe → (base, rôle PG)* |

## Client `pgate-cli`

- Public (pas de secret), **Standard flow** activé, implicit et direct access
  grants (mot de passe) désactivés.
- **PKCE obligatoire** : *Proof Key for Code Exchange Code Challenge Method* =
  `S256`. Une demande sans `code_challenge` est refusée.
- **Redirect URI** : `http://127.0.0.1/*`. Keycloak accepte n'importe quel port
  sur l'adresse de loopback (RFC 8252) : la CLI écoute sur un port éphémère.
  Ne pas ajouter `localhost` ni d'autre hôte.
- **OAuth 2.0 Device Authorization Grant** activé, pour les machines sans
  navigateur. Le PKCE étant obligatoire sur le client, la demande de device
  code doit elle aussi porter `code_challenge` / `code_challenge_method=S256`,
  et l'échange du device code le `code_verifier`.
- **Full scope allowed** désactivé ; seul le rôle `pgate-api/pgate-admin` est
  dans le scope du client. Le token ne transporte donc aucun autre rôle de
  l'utilisateur.
- Deux mappers sur le **scope dédié du client** (`pgate-cli-dedicated`), et non
  sur un scope par défaut du realm — les autres applications du realm ne sont
  pas touchées :
  - *Audience* : `included.client.audience = pgate-api`, access token seulement ;
  - *Group Membership* : claim `groups`, **Full group path désactivé**, access
    token seulement.

## Client `pgate-console`

Pour la [console web](../observability/console.md). Comme `pgate-cli`, à ces différences près :

- **Redirect URI** : `https://<pgated>/console/*` (en dev :
  `http://localhost:8080/console/*`), la même valeur en *Valid post logout
  redirect URIs* ; **Web origins** : `+` (les origines des redirect URIs), le
  navigateur appelant le token endpoint ;
- pas de *Device Authorization Grant* ;
- mêmes PKCE `S256`, *Full scope allowed* désactivé avec le seul rôle
  `pgate-api/pgate-admin`, mêmes deux mappers (*Audience*, *Group
  Membership*) sur `pgate-console-dedicated`.

C'est un client à part, et non `pgate-cli`, pour que `pgated` reconnaisse ses
jetons (claim `azp`) et ne leur accorde que des lectures. Sans console
(`pgate.console.enabled: false`), ne pas le créer.

## Client `pgate-api`

Bearer-only : aucun flow, aucun secret utile. Il n'existe que pour servir
d'audience et porter le rôle client `pgate-admin`.

## Contenu de l'access token

Exemple (utilisatrice `carol` du realm de dev, claims utiles seulement) :

```json
{
  "iss": "http://localhost:8081/realms/pgate",
  "aud": "pgate-api",
  "azp": "pgate-cli",
  "sub": "460def71-2f7b-4f00-8885-b6b484de7064",
  "preferred_username": "carol",
  "groups": ["db-app-write"],
  "resource_access": { "pgate-api": { "roles": ["pgate-admin"] } },
  "acr": "1",
  "auth_time": 1796289242
}
```

Lecture côté `pgated` (`r2e-security`, `StandardClaims`) :

| Donnée | Emplacement | Accès r2e |
|---|---|---|
| Identité stable | `sub` | `claims.sub` |
| Nom affiché / audit | `preferred_username` | `claims.preferred_username` |
| Audience à exiger | `aud` = `pgate-api` | `SecurityConfig::new(jwks, issuer, "pgate-api")` |
| Rôle d'administration | `resource_access["pgate-api"].roles` | `claims.client_roles("pgate-api")` |
| Groupes | `groups` (claim non standard) | `claims.extra` → `extract_string_array` |
| Niveau et heure du login | `acr`, `auth_time` | `claims.extra` ; recopiés dans le certificat pour [`require_acr` et `max_auth_age_secs`](../access/step-up.md) |

Conséquences pour l'implémentation :

- `pgated` lit les **rôles client de `pgate-api`**
  (`resource_access.pgate-api.roles`), pas `realm_access` : c'est ce qui donne
  `is_admin` à l'identité, que les routes `/api/v1/admin/*` vérifient ;
- un utilisateur sans rôle n'a **pas** de claim `resource_access` du tout, et un
  utilisateur sans groupe n'a pas de claim `groups` : les deux se lisent comme
  des listes vides ;
- `groups` contient des **noms courts** (`db-app-read`), pas des chemins
  (`/db-app-read`). Ils sont recopiés dans le certificat : garder des noms
  courts et éviter les sous-groupes homonymes, qui deviendraient
  indiscernables. Token mesuré en dev : ~1,1 à 1,2 ko pour un à deux groupes.

## Authentification renforcée (step-up)

Pour les bases qui posent `require_acr` ou `max_auth_age_secs`
([Authentification renforcée par base](../access/step-up.md)), `pgated` lit deux claims de l'access token et
la CLI envoie deux paramètres à l'endpoint d'autorisation :

| Sens | Nom | Ce que le realm doit faire |
|---|---|---|
| token → `pgated` | `acr` | dire à quel niveau l'utilisateur s'est authentifié |
| token → `pgated` | `auth_time` | dire quand (secondes Unix) |
| CLI → Keycloak | `acr_values=<niveaux acceptés>` | faire monter l'utilisateur à ce niveau, même si sa session SSO est ouverte |
| CLI → Keycloak | `max_age=0` | redemander l'authentification maintenant |

Le flux attendu, pour deux niveaux (mot de passe, puis second facteur) :

1. *Authentication → Flows* : dupliquer `browser`. Dans le sous-flux des
   formulaires, deux sous-flux **conditionnels** :
   - le premier commence par *Condition - Level of Authentication* avec
     *Level of Authentication (LoA)* = `1`, suivi de *Username Password
     Form* ;
   - le second commence par la même condition avec LoA = `2`, suivi du second
     facteur (*OTP Form*, *WebAuthn Authenticator*…).

   *Max Age* de chaque condition dit combien de temps le niveau reste acquis
   dans la session SSO : passé ce délai, Keycloak le redemande. Le régler au
   plus à la durée voulue pour `max_auth_age_secs`.
2. Lier ce flux comme *Browser flow* du realm, ou du seul client `pgate-cli`
   (*Advanced → Authentication flow overrides*) si le realm est partagé.
3. Garder sur `pgate-cli` les scopes par défaut `acr` (mapper *acr loa
   level*) et `basic` (mapper `auth_time`, Keycloak 25 et suivants) : ce sont
   eux qui mettent les deux claims dans l'access token.
4. Pour des noms plutôt que des nombres (`gold`), *Realm settings → General
   → ACR to LoA Mapping* (ou *pgate-cli → Advanced*) : `gold = 2`. Le token
   porte alors le nom, et `require_acr` doit le nommer à l'identique.
5. Vérifier : `pgate login --step-up <base>` demande le second facteur, puis
   `pgate admin audit --event cert_issued --limit 1 --json` montre
   `"acr":"2"`.

Sans ce flux, Keycloak ne tient pas compte de `acr_values` : il connecte
l'utilisateur et annonce `acr: 1` pour un login avec mot de passe (`0` quand
la session SSO du navigateur a suffi). `pgate login --step-up` le voit et
échoue en le disant ; la base reste fermée. C'est l'état du realm de
développement, qui n'a pas de second facteur.

Le *Device Authorization Grant* reçoit les mêmes paramètres, sans garantie
que Keycloak les applique sur ce flux : pour une base à `require_acr`,
utiliser le login par navigateur.

## Durées de vie

| Paramètre Keycloak | Valeur | Pourquoi |
|---|---|---|
| Access Token Lifespan | 5 min | présenté à l'API de contrôle ; court car non révocable |
| SSO Session Idle | 10 h | borne la vie du refresh token sans activité |
| SSO Session Max | 10 h | borne absolue : au-delà, nouveau `pgate login` |
| Device code lifespan / polling | 10 min / 5 s | device flow |

Le refresh token d'un client public vit aussi longtemps que la session SSO :
10 h, soit plus que le certificat (8 h). La CLI peut donc rappeler l'API de
contrôle (`db ls`, renouvellement) pendant toute la validité du certificat sans
redemander de mot de passe. Fermer la session côté Keycloak (logout, désactivation
du compte) invalide le refresh token ; l'access token en cours reste valable au
plus 5 minutes, et le certificat jusqu'au verrouillage de l'identité côté
pgate — automatique quand le compte est désactivé
([Suivi de Keycloak](keycloak-sync.md)), ou manuel ([Révocation](../access/revocation.md)).

Si le realm de production impose des sessions SSO plus courtes que 8 h, deux
options : réduire `pgate.ca.cert_ttl_secs` en dessous, ou surcharger les durées
de session au niveau du client `pgate-cli` (*Advanced → Client Session Idle /
Max*).

## Endpoints utilisés

Base : `https://<keycloak>/realms/<realm>`.

| Qui | Endpoint | Usage |
|---|---|---|
| CLI | `/.well-known/openid-configuration` | découverte |
| `pgated` | `/protocol/openid-connect/certs` | JWKS, validation des tokens ; l'URL est déduite de l'issuer, ou donnée par `jwks_url` |
| console web | `/protocol/openid-connect/auth`, `/token`, `/logout` | Authorization Code + PKCE depuis le navigateur ; l'issuer et le client viennent de `GET /api/v1/console` |
| CLI | `/protocol/openid-connect/auth` | Authorization Code + PKCE |
| CLI | `/protocol/openid-connect/auth/device` | device flow |
| CLI | `/protocol/openid-connect/token` | échange du code, refresh |
| CLI | `/protocol/openid-connect/logout` | `pgate logout` |
| `pgated` | `/protocol/openid-connect/token` | token du client `pgate-sync` (client credentials) |
| `pgated` | `/admin/realms/<realm>/users/{id}`, `…/users/{id}/groups`, `…/users/count` | suivi des comptes désactivés et des sorties de groupe ; rôle `view-users` de `realm-management` ([Suivi de Keycloak](keycloak-sync.md)) |

L'`iss` du token est l'URL **publique** de Keycloak telle que le navigateur la
voit : `pgated` doit être configuré avec cette même URL comme issuer, même s'il
joint Keycloak par une adresse interne pour le JWKS.

## Realm de développement

Utilisateurs (mot de passe = nom d'utilisateur) :

| Utilisateur | Groupes | Rôle `pgate-admin` |
|---|---|---|
| `alice` | `db-app-read` | non |
| `bob` | `db-app-read`, `db-app-write` | non |
| `carol` | `db-app-write` | oui |

Console d'administration : http://localhost:8081 (`admin` / `admin`).

En dehors de `pgate login`, `dev/keycloak/token.sh <utilisateur>` obtient
un jeu de tokens par le même chemin que la CLI (Authorization Code + PKCE sur
redirect loopback) :

```sh
dev/keycloak/token.sh carol | jq -r .access_token
```

L'import ne se fait que si le realm n'existe pas encore. Après une modification
du JSON : `docker compose up -d --force-recreate keycloak` (le Keycloak de dev
n'a pas de volume, il repart de zéro).

## Reproduire en production

À faire dans le realm de l'entreprise, par un administrateur du realm. Ne pas
importer le fichier de dev : il crée un realm et des comptes de test.

1. **Client `pgate-api`** — *Clients → Create* : OpenID Connect, ID `pgate-api`,
   *Client authentication* activé, tous les flows décochés. Onglet *Roles* :
   créer `pgate-admin`.
2. **Client `pgate-cli`** — ID `pgate-cli`, *Client authentication* désactivé
   (public), cocher *Standard flow* et *OAuth 2.0 Device Authorization Grant*,
   décocher *Direct access grants*. *Valid redirect URIs* : `http://127.0.0.1/*`.
   *Web origins* : vide.
3. *pgate-cli → Advanced → Proof Key for Code Exchange Code Challenge Method* :
   `S256`.
4. *pgate-cli → Client scopes → pgate-cli-dedicated → Scope* : désactiver *Full
   scope allowed*, puis *Assign role* → filtrer par client → `pgate-api
   pgate-admin`.
5. *pgate-cli-dedicated → Mappers → Configure a new mapper* :
   - *Audience* : *Included Client Audience* = `pgate-api`, *Add to access
     token* seulement ;
   - *Group Membership* : *Token Claim Name* = `groups`, *Full group path*
     désactivé, *Add to access token* seulement.
6. **Groupes** : créer (ou réutiliser, s'ils viennent d'un annuaire) les groupes
   référencés par `pgate.policy.rules`. Attribuer `pgate-admin` aux
   administrateurs, de préférence via un groupe (*Groups → Role mapping*).
7. **Durées** : *Realm settings → Tokens / Sessions* selon le tableau ci-dessus,
   ou au niveau du client si le realm est partagé.
8. **Client `pgate-sync`** — voir
   [Suivi de Keycloak](keycloak-sync.md#configuration) : client confidentiel,
   *Service accounts roles* seul, rôle `realm-management view-users`.
9. **Client `pgate-console`**, si la console web est servie — comme les
   étapes 2 à 5, avec *Valid redirect URIs* et *Valid post logout redirect
   URIs* = `https://<pgated>/console/*`, *Web origins* = `+`, sans *Device
   Authorization Grant*.
10. **Vérifier** un token réel (*Clients → pgate-cli → Client scopes → Evaluate*,
   choisir un utilisateur, *Generated access token*) : `aud` contient
   `pgate-api`, `groups` contient des noms courts, `resource_access.pgate-api.roles`
   n'apparaît que pour un administrateur, et aucun autre rôle n'est présent.

Pour garder dev et prod alignés, toute modification de cette procédure se fait
d'abord dans `dev/keycloak/pgate-realm.json`.
