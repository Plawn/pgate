# CLI `pgate`

`pgate` tourne sur le poste de l'utilisateur. Elle ouvre une session SSO,
fabrique une clé privée locale et obtient de `pgated` un certificat de courte
durée pour cette clé.

## Se connecter

```sh
pgate login --server https://pgate.example.com
```

1. La CLI demande à `pgated` où se connecter (`GET /api/v1/auth` : realm
   Keycloak et client public).
2. Elle ouvre le navigateur sur la page de login Keycloak (Authorization Code
   + PKCE S256). Le retour se fait sur `http://127.0.0.1:<port>/callback`, un
   port libre choisi à chaque login ; seule la redirection portant le `state`
   de ce login est acceptée.
3. Elle génère une paire de clés ECDSA P-256 et envoie un CSR à
   `POST /api/v1/certs` avec le token d'accès.
4. Elle vérifie le certificat reçu contre la CA renvoyée, puis l'enregistre.

La clé privée ne quitte jamais le poste. Le token d'accès n'est jamais écrit
sur disque.

| Option | Effet |
|---|---|
| `--server <url>` (`PGATE_SERVER`) | Adresse de `pgated`. Inutile ensuite : le profil la retient. |
| `--no-browser` | Affiche l'URL au lieu d'ouvrir le navigateur (même machine). |
| `--device` | Poste sans navigateur : affiche un code à saisir depuis un autre appareil (Device Authorization Grant). |
| `--force` | Repasse par le SSO même si la session est encore valide. |
| `--timeout <s>` | Attente maximale du login navigateur (300 s par défaut). |

Tant que la session SSO est valide, `pgate login` renouvelle le certificat
sans rouvrir le navigateur (refresh token). Quand elle a expiré ou a été
fermée côté Keycloak, le login repasse par le SSO.

## État et déconnexion

```sh
pgate status    # utilisateur, groupes, validité restante du certificat
pgate logout    # révoque le refresh token, supprime clé, certificat et token
```

`pgate status` sort en code 1 si le certificat a expiré ou si aucun login n'a
eu lieu. `pgate logout` supprime toujours les fichiers locaux, même si
Keycloak est injoignable (un avertissement le signale).

## Profils

Un profil = un serveur `pgated`. Par défaut il porte le nom de l'hôte
(`pgate.example.com`, `localhost-8080`) ; `--profile <nom>` (`PGATE_PROFILE`)
en choisit un autre. Le dernier login devient le profil courant.

```sh
pgate login --server https://pgate.staging.example.com --profile staging
pgate status --profile staging
```

## Ce qui est stocké

`~/.pgate` (ou `$PGATE_HOME`), répertoires en `0700` :

| Fichier | Contenu |
|---|---|
| `current` | Nom du profil courant. |
| `profiles/<nom>/key.pem` | Clé privée, `0600`. Régénérée à chaque certificat. |
| `profiles/<nom>/cert.pem` | Certificat client. |
| `profiles/<nom>/ca.pem` | CA des certificats utilisateurs renvoyée par `pgated`. |
| `profiles/<nom>/profile.json` | Serveur, realm, identité, série et expiration du certificat. |
| `profiles/<nom>/refresh_token` | Refresh token, `0600` — seulement sans trousseau. |

Le refresh token va dans le trousseau du système (service `pgate`) quand il
fonctionne, sinon dans le fichier ci-dessus. `PGATE_TOKEN_STORE` force le
choix : `auto` (défaut), `keyring` ou `file`.

## Bases accessibles

```console
$ pgate db ls
DATABASE  ROLES
demo      demo_ro, demo_rw
```

La liste est demandée à `pgated` avec un access token frais (obtenu par le
refresh token, sans navigateur) : elle reflète vos groupes Keycloak du moment
et la politique en vigueur, pas le contenu du certificat local. Si une base
ouverte ici refuse la connexion, votre certificat date d'avant un changement
de groupes : `pgate login` en émet un nouveau.

Avec un seul rôle sur une base, inutile de le nommer : le proxy le prend par
défaut.

## Erreurs courantes

| Message | Cause |
|---|---|
| `cannot reach https://…` | `pgated` ou Keycloak injoignable. |
| `login cancelled` | Login refusé ou annulé dans le navigateur. |
| `login timed out` | Aucun retour du navigateur dans le délai. |
| `… refused to issue a certificate: this identity is locked` | Compte verrouillé par un admin. |
| `your session has expired or was revoked: run \`pgate login\`` | Session Keycloak terminée : `db ls` ne peut plus obtenir de token. |
| `your certificate has expired: run \`pgate login\`` | Certificat expiré (8 h par défaut). |

Codes de sortie : `0` succès, `1` erreur, `2` commande pas encore disponible
ou arguments invalides.
