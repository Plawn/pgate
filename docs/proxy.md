# Le port PostgreSQL

`pgated` écoute le protocole PostgreSQL sur `pgate.listener.listen` (6432 par
défaut). Un client s'y authentifie avec le certificat court obtenu par
`pgate login` : aucun mot de passe ne circule côté client.

État : terminaison TLS, lecture du startup et identité (#1582). Le relais vers
la base cible arrive avec #1583, la politique d'accès avec #1584 ; d'ici là une
connexion authentifiée s'arrête à l'étape d'autorisation avec une erreur
`0A000`.

## Déroulé d'une connexion

```text
accept TCP
  ├─ 1er octet 0x16 ──────────────► TLS direct (ALPN « postgresql » obligatoire)
  ├─ SSLRequest ── réponse « S » ─► TLS
  ├─ GSSENCRequest ── « N » ──────► (une fois) retour au début
  ├─ CancelRequest ───────────────► traité sans authentification (#1583)
  └─ StartupMessage en clair ─────► refus : TLS obligatoire
TLS ─► StartupMessage ─► certificat client ─► identité ─► autorisation
```

- TLS 1.2 ou 1.3 (rustls). Les deux négociations de PostgreSQL sont acceptées :
  la classique (`SSLRequest`) et la directe de PostgreSQL 17
  (`sslnegotiation=direct`).
- Après `SSLRequest`, `pgated` ne lit que les 8 octets de la demande : rien de
  ce qu'un attaquant injecterait en clair avant le handshake n'est interprété
  dans la session chiffrée.
- Le startup donne le rôle PostgreSQL (`user`) et la base (`database`, par
  défaut le rôle) demandés. Ce ne sont que des **demandes** : l'identité vient
  du certificat, jamais du startup.
- Une fois le certificat vérifié, la session porte
  `{ identity { sub, username, groups, is_admin }, cert_serial, cert_not_after, startup, peer }`
  (`pg::session::ClientSession`), l'entrée de l'étape d'autorisation.

## Vérification du certificat client

Le handshake TLS **demande** un certificat client et vérifie que le client en
détient la clé privée, mais ne le juge pas : la vérification contre les CA
utilisateurs (`pgate.ca`, chaîne, dates, usage `clientAuth`, voir
[`certificates.md`](certificates.md)) a lieu juste après, avant tout autre
traitement. Ainsi un refus est une `ErrorResponse` PostgreSQL que `psql`
affiche, et non une alerte TLS illisible.

| Cas | SQLSTATE | Message |
|---|---|---|
| Connexion en clair | `28000` | `pgate only accepts TLS connections with a client certificate` |
| Pas de certificat client | `28000` | `a client certificate is required` |
| Certificat expiré | `28000` | `your pgate certificate has expired` (indice : `pgate login`) |
| Certificat pas encore valide | `28000` | `your pgate certificate is not valid yet` |
| Certificat d'une autre CA | `28000` | `the client certificate was not issued by this pgate` |
| Certificat invalide (pas un certificat utilisateur) | `28000` | `the client certificate is not a valid pgate certificate` |
| Identité verrouillée | `28000` | `this identity is locked` |
| Limite de sessions atteinte | `53300` | `pgate has reached its session limit, try again later` |
| Startup malformé | `08P01` | selon le défaut |
| Protocole autre que 3.x | `0A000` | `unsupported frontend protocol …` |

Chaque refus et chaque authentification réussie produit une ligne d'audit
(cible de log `pgate::audit`, événements `pg_auth_failed` avec `reason`, et
`pg_authenticated` avec `sub`, `username`, `serial`, `database`, `role`,
`peer`).

## Configuration (`pgate.listener`)

| Clé | Défaut | Rôle |
|---|---|---|
| `listen` | `0.0.0.0:6432` | Adresse d'écoute (`PGATE_PG_LISTEN`). |
| `tls_cert`, `tls_key` | — (obligatoires) | Certificat serveur (chaîne PEM, feuille en premier) et sa clé (`PGATE_PG_TLS_CERT`, `PGATE_PG_TLS_KEY`). `pgated` refuse de démarrer sans. |
| `max_sessions` | 512 | Sessions authentifiées simultanées ; au-delà, erreur `53300`. |
| `handshake_timeout_secs` | 10 | Budget du accept jusqu'à la fin de l'authentification ; dépassé, la connexion est fermée. |
| `shutdown_timeout_secs` | 5 | Délai laissé aux sessions ouvertes à l'arrêt. |

Le certificat serveur vient de n'importe quelle PKI (ACME, CA d'entreprise) et
n'a aucun lien avec la CA des certificats utilisateurs. En développement,
`dev/gen-certs.sh` en crée un auto-signé (`dev/certs/pgated.{crt,key}`, SAN
`localhost`, `127.0.0.1`, `::1`).

En plus des `max_sessions` sessions, 64 connexions peuvent être en cours de
handshake (ou en train de recevoir leur refus) ; au-delà, la connexion TCP est
fermée sans message.

## Se connecter à la main

`pgate db connect` (#1585) fera ceci tout seul. En attendant, avec les fichiers
écrits par `pgate login` (`~/.pgate/profiles/<profil>/`) :

```sh
psql "host=localhost port=6432 dbname=demo user=demo_ro sslmode=verify-full \
      sslrootcert=dev/certs/pgated.crt \
      sslcert=$HOME/.pgate/profiles/localhost-8080/cert.pem \
      sslkey=$HOME/.pgate/profiles/localhost-8080/key.pem"
```

`sslrootcert` vérifie le **serveur** (le certificat de `pgated`, ou la CA qui
l'a signé) ; `ca.pem` du profil est la CA des certificats utilisateurs et ne
sert pas ici.

## Limites connues

- Un `CancelRequest` est accepté puis ignoré tant qu'il n'y a pas de session à
  annuler (#1583).
- Pas de révocation par numéro de série avant expiration : seul le verrou
  d'identité s'applique (#1586).
- La limite de connexions en handshake est globale, pas par adresse source.
