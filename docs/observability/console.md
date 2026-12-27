# Console web

Une vue en **lecture seule**, pour les administrateurs, de ce que montre
`pyle admin` : les sessions ouvertes, les appareils, les verrous, la piste d'audit et les
demandes d'accès. Elle est servie par `pyled` sous `/console`, sur le port de
l'API de contrôle, et se connecte par le SSO Keycloak.

```
https://pyle.example.com/console/
```

Elle ne pose pas de verrou, ne ferme pas de session et ne répond pas à une
demande : ces gestes restent dans la CLI ([CLI `pyle`](../usage/cli.md)), et `pyled` les
refuse à un jeton de la console quoi que fasse la page.

## Les pages

| Page | Ce qu'elle lit | Équivalent |
|---|---|---|
| Sessions | `GET /api/v1/admin/sessions` | `pyle admin sessions` |
| [Devices](../usage/devices.md) | `GET /api/v1/admin/devices` | `pyle admin devices` |
| Locks | `GET /api/v1/admin/locks` | `pyle admin locks` |
| Access requests | `GET /api/v1/admin/requests` (`?all=true` pour celles déjà traitées) | `pyle admin requests` |
| Audit trail | `GET /api/v1/admin/audit` | `pyle admin audit` |

La page des sessions a une colonne *Application*, l'`application_name` que
le client a déclaré (`psql`, `pyle-mcp/claude-code`…), et un filtre sur
cette colonne, appliqué dans la page aux sessions déjà lues. C'est ce que le
client dit être, pas une preuve ([Audit et observabilité](audit.md#la-piste-daudit)).

La piste d'audit a les filtres de `pyle admin audit` : utilisateur (nom ou
identifiant Keycloak), événement, base, session, `since` (une durée comme
`30m`, `24h`, `7d`) et le nombre de lignes. Elle a en plus *Application*,
appliqué par `pyled` (`application` de l'API) : comme sur la page des
sessions, une partie de l'`application_name` sans tenir compte de la casse,
`pyle-mcp/` ou `pyle-cli/run` ; il ne retient que les `pg_session_start`,
dont la session se lit ensuite par son filtre. Sans base d'état (`pyle.store.url`), la page des demandes
dit qu'elles sont désactivées, et celle de l'audit que seule la mémoire de
l'instance est lue.

Rien n'est rafraîchi tout seul : chaque page a son bouton. L'interface est en
anglais, comme la CLI.

## Mettre en service

1. **Keycloak** : créer le client public `pyle-console`
   ([Keycloak](../identity/keycloak.md#client-pyle-console)), avec pour *redirect
   URI* `https://<pyled>/console/*`.
2. **Configuration** : rien à faire si le client s'appelle `pyle-console`.

```yaml
pyle:
  console:
    enabled: true              # false : rien n'est servi sous /console
    client_id: pyle-console
```

| Clé | Défaut | Rôle |
|---|---|---|
| `enabled` | `true` (`PYLE_CONSOLE_ENABLED`) | `false` : `/console` et les deux routes de la console répondent 404. |
| `client_id` | `pyle-console` | Client public Keycloak de la page. Ses jetons ne font que lire. |

3. **Exposition** : la console est sur le port de l'API (8080). Elle doit être
   jointe en HTTPS, par le même nom que l'API : le navigateur n'accepte le
   login (PKCE, Web Crypto) que sur une origine sûre, `localhost` excepté.

En développement : `http://localhost:8080/console/`, utilisateur `carol` du
realm de dev.

## Qui entre

Le login est celui de Keycloak (Authorization Code + PKCE, dans le
navigateur). La page demande ensuite `GET /api/v1/admin/console` :

- un administrateur (rôle `pyle-admin`, non verrouillé) entre, et l'ouverture
  est tracée (`console_opened`) ;
- un autre utilisateur voit qu'il n'a pas le rôle, et rien d'autre : les
  quatre lectures sont de toute façon refusées par l'API (`console_refused`).

Les contrôles sont ceux de l'API ([API de contrôle](../reference/api.md)) : la page n'a aucun droit
à elle, elle présente le jeton de la personne.

## Lecture seule, côté serveur

La page n'a pas de bouton qui écrit, mais ce n'est pas là qu'est la garantie.
`pyled` refuse toute requête autre que `GET`, `HEAD` ou `OPTIONS` sous
`/api/` quand le jeton a été émis pour le client de la console (claim `azp`) :

```
HTTP/1.1 403 Forbidden
{"error":"the web console is read-only: use the pyle CLI"}
```

Un jeton volé dans un navigateur ne permet donc ni verrou, ni fermeture de
session, ni approbation, ni émission de certificat (`POST /api/v1/certs`) : il
lit ce qu'un administrateur lit, jusqu'à son expiration. Chaque refus est
tracé (`console_write_refused`).

## Ce que le navigateur reçoit

- Les fichiers sont dans le binaire : pas de CDN, pas de requête vers un tiers.
  La page n'appelle que `pyled` et Keycloak.
- En-têtes de toutes les réponses sous `/console` : `Content-Security-Policy`
  (`default-src 'self'`, `connect-src` limité à `pyled` et à l'origine du
  realm, pas de script en ligne, `frame-ancestors 'none'`),
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`.
- Les jetons sont gardés dans le `sessionStorage` de l'onglet : fermer l'onglet
  les oublie. *Sign out* les efface et ferme la session SSO chez Keycloak.

## Traces

| Événement | Quand | Champs |
|---|---|---|
| `console_opened` | un administrateur ouvre la console | `username`, `sub` |
| `console_refused` | quelqu'un qui n'est pas administrateur s'y connecte, ou un administrateur verrouillé, ou les verrous ne peuvent pas être lus | `username`, `sub` |
| `console_write_refused` | un jeton de la console demande autre chose qu'une lecture | `method`, `path`, `peer` |

```sh
pyle admin audit --event console_opened --since 7d
```

Les lectures elles-mêmes ne sont pas tracées, pas plus que celles de
`pyle admin`.

## Construire

L'image officielle contient la console. Pour un binaire compilé à la main :

```sh
cd console && bun install --frozen-lockfile && bun run build   # console/dist
cargo build --release -p pyle-proxy                            # l'embarque
```

Sans `console/dist`, `cargo build` réussit quand même : `/console` sert alors
une page qui dit que la console n'a pas été construite, et `pyled` le signale
au démarrage. Le front (SolidJS, `console/`) se développe avec `bun run dev`,
qui renvoie `/api` vers un `pyled` local sur le port 8080 ; ajouter alors
l'adresse de vite (`http://localhost:5173/console/*`) aux *redirect URIs* du
client de dev.

## Limites

- **Pas d'action.** Verrouiller, fermer une session, approuver ou refuser une
  demande : `pyle admin`.
- **Pas de rejeu des sessions enregistrées** dans la console :
  `pyle admin replay` ([Enregistrement des sessions](session-recording.md)).
- **`azp` désigne le client, pas la personne** : un administrateur qui se
  connecte avec la CLI garde tous ses droits. La lecture seule protège contre
  ce qu'un navigateur peut laisser fuir, pas contre un administrateur.
- **Un `pyled` par console** : la page parle à l'instance qui la sert ; les
  sessions et l'audit sont ceux de toutes les instances quand elles partagent
  la base d'état.
