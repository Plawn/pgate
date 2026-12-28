# Échange de clés post-quantique

Un trafic chiffré enregistré aujourd'hui peut être déchiffré le jour où un
ordinateur quantique casse l'échange de clés qui l'a protégé. Pour une base
de données, ce trafic contient les données elles-mêmes. pyle négocie donc
par défaut un échange de clés **hybride**, `X25519MLKEM768` : X25519 et
ML-KEM-768 (FIPS 203) combinés, le secret restant sûr tant que l'un des deux
tient.

## Ce qui est couvert

| liaison | comportement | réglage |
|---|---|---|
| clients → port PostgreSQL de `pyled` | selon la politique | `pyle.listener.tls_key_exchange` |
| `pyled` → base cible | selon la politique | `pyle.databases.<nom>.tls_key_exchange` ou `pyle.instances.<nom>.tls_key_exchange` |
| `pyle db proxy`, `db query`, `run`, `mcp` → `pyled` | hybride proposé en premier | aucun : le port décide |
| `pyle` → API de `pyled`, Keycloak | hybride proposé en premier | aucun |
| `pyled` → Keycloak, webhook, S3, AWS, base du store | hybride proposé en premier | aucun |

« Proposé en premier » : la liaison passe en hybride quand le serveur d'en
face le connaît, et en classique sinon.

## Ce qui ne l'est pas

- **Les signatures.** La CA utilisateurs et les certificats restent en ECDSA
  P-256, les jetons de Keycloak en RS256. Une signature ne protège que le
  moment de la connexion : la casser plus tard ne déchiffre rien de ce qui a
  été enregistré.
- **L'API de contrôle côté serveur.** Elle est servie en HTTP, TLS se termine
  sur le reverse proxy placé devant ([Modèle de sécurité](../project/security.md)) : c'est lui
  qui doit proposer `X25519MLKEM768`.
- **Un client qui ne passe pas par `pyle`.** `psql`, pgjdbc ou un pilote en
  direct sur le port négocient ce que leur bibliothèque TLS connaît. Avec
  `prefer-pq`, ils se connectent en classique.
- **TLS 1.2.** L'échange hybride n'existe qu'en TLS 1.3.

## La politique

`tls_key_exchange` prend une de ces trois valeurs, sur le port et sur chaque
base :

| valeur | groupes | versions de TLS |
|---|---|---|
| `prefer-pq` (défaut) | `X25519MLKEM768`, puis X25519, P-256, P-384 | 1.2 et 1.3 |
| `require-pq` | `X25519MLKEM768` seul | 1.3 seul |
| `classical` | X25519, P-256, P-384 | 1.2 et 1.3 |

```yaml
pyle:
  listener:
    tls_key_exchange: require-pq
  databases:
    demo:
      host: pg-demo.internal
      tls_ca: /etc/pyle/demo-ca.crt
      tls: verify-full
      tls_key_exchange: prefer-pq
```

- `prefer-pq` ne casse aucun client : celui qui ne connaît pas l'hybride
  négocie un groupe classique.
- `require-pq` sur le port refuse tout client sans ML-KEM. Passent : le CLI
  `pyle` (tunnel compris), libpq et les pilotes liés à OpenSSL 3.5 ou plus
  récent. Ne passent pas, à ce jour : un client rustls sur `ring`, les
  bibliothèques TLS plus anciennes. À vérifier client par client avant de
  l'activer.
- `require-pq` sur une base demande une cible qui connaît l'hybride :
  PostgreSQL lié à OpenSSL 3.5 ou plus récent. Avec `tls: disable`, `pyled`
  refuse de démarrer : il n'y a pas d'échange de clés à exiger.
- `classical` sert à écarter l'hybride le temps d'un diagnostic, ou devant un
  équipement réseau qui supporte mal le premier message TLS plus long
  (environ 1 200 octets de plus).

## Ce que voit un client refusé

Le handshake échoue avant toute authentification : rien n'entre dans le
journal d'audit. Le client reçoit une alerte TLS `handshake_failure`
(`psql` : `SSL error: ... handshake failure`). Quand c'est la cible qui ne
connaît pas l'hybride, la session du client est refusée comme pour toute
cible injoignable, et la raison est dans les journaux de `pyled`.

## Vérifier

Avec OpenSSL 3.5 ou plus récent, sur le port de `pyled` :

```sh
openssl s_client -connect localhost:6432 -starttls postgres \
  -groups X25519MLKEM768 </dev/null 2>/dev/null | grep -i 'group\|Temp Key'
```

Sous `tls_key_exchange: classical`, la même commande échoue ; sous
`require-pq`, c'est `-groups X25519` qui échoue.

Côté `pyled`, le groupe négocié avec chaque client est journalisé au niveau
`debug` (`TLS on the PostgreSQL port`, champ `key_exchange`).

## Construction

L'hybride vient d'aws-lc (`aws-lc-rs`), le fournisseur cryptographique de
rustls dans `pyled` et dans le CLI. Sa compilation demande un compilateur C,
et `cmake` selon la plateforme ; sous Windows, la release utilise les objets
assembleur fournis par la crate (`AWS_LC_SYS_PREBUILT_NASM`).
