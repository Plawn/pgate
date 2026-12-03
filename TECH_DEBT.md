# Dette technique

Ce qui est connu, assumé pour l'instant, et à reprendre un jour. Une entrée
par sujet : ce qui se passe, pourquoi c'est ainsi, ce qu'il faudrait faire.

## Les erreurs de la cible après authentification passent telles quelles

**Constat.** Une fois `pgated` authentifié auprès de la base cible, une
`ErrorResponse` qu'elle renvoie avant la fin de l'ouverture de session est
transmise au client octet pour octet
(`crates/pgate-proxy/src/pg/session/serve.rs`, `open_upstream`, cas `UpstreamError::Refused { authenticated: true, .. }`). Son texte vient de
PostgreSQL et peut nommer ce que `pgate` cache par ailleurs : le nom réel de
la base (`dbname` de la configuration, quand il diffère du nom exposé), ou le
rôle tel que la cible le connaît.

**Pourquoi.** Ces erreurs sont celles qui aident l'utilisateur (base
inexistante, trop de connexions, rôle sans droit `CONNECT`) ; les réécrire
toutes ferait perdre le code SQLSTATE et le message que les clients savent
afficher. Les refus d'authentification de la cible, eux, ne passent jamais :
ils sont remplacés par un message de `pgate`.

**À faire.** Garder le SQLSTATE et la sévérité, et remplacer le message par
un texte de `pgate` quand il contient le `dbname` réel ou un nom d'hôte ; ou
ne laisser passer qu'une liste de codes connus.
