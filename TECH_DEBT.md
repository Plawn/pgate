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

## La limite de certificats par identité vaut par instance

**Constat.** `pgate.api.cert_rate_limit` est compté dans la mémoire de chaque
`pgated` (`crates/pgate-proxy/src/rate_limit.rs`). Derrière un répartiteur,
une identité obtient jusqu'à *n* fois `max` certificats par fenêtre avec *n*
instances.

**Pourquoi.** La limite protège la CA d'un client qui boucle, pas d'un
attaquant : un facteur 2 ou 3 ne change pas ce rôle, et la compter dans la
base d'état ajouterait une écriture à chaque émission.

**À faire.** Si la limite devient une garantie (quota, facturation), la
compter dans la base d'état, à côté des verrous.

## La chaîne de publication n'a jamais tourné

**Constat.** `.github/workflows/release.yml`, `install.sh`, `install.ps1` et
la construction de la CLI sous Windows ont été écrits sans qu'un tag ait
encore été poussé : ils n'ont été vérifiés qu'à la lecture (et `install.sh`
par `sh -n`). L'image, elle, a été construite et démarrée en local.

**Pourquoi.** Publier une version est une décision, pas un test.

**À faire.** Au premier tag `v*`, suivre le workflow jusqu'au bout et essayer
les deux scripts d'installation sur un poste vierge ; corriger puis retirer
cette entrée.
