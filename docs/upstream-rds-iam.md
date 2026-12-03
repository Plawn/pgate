# Authentification vers Amazon RDS et Aurora par jeton IAM

`auth: cert` demande d'écrire `pg_hba.conf` et de poser sa CA sur le
serveur : impossible sur Amazon RDS et Aurora. Leur équivalent sans mot de
passe est l'authentification IAM, que `pgated` parle avec `auth: rds-iam` : à
chaque session il signe, avec ses propres identifiants AWS, un jeton valable
quinze minutes pour ce rôle sur cette instance, et l'instance le vérifie
auprès d'IAM.

```
client ── mTLS, certificat utilisateur ─────────────────────► pgated
pgated ── TLS vérifié, jeton IAM signé pour <rôle>, 15 min ─► RDS / Aurora
```

Ce que ça change : plus de mot de passe de base dans la configuration de
`pgated`, rien à faire tourner côté base, et ce que `pgated` peut faire sur
quelle instance se lit dans une politique IAM, qui se retire d'AWS sans
toucher à la base.

## Mise en place

### 1. Côté AWS

Activer l'authentification IAM sur l'instance ou le cluster (*IAM database
authentication*), puis donner à l'identité AWS de `pgated` (rôle de
l'instance, du pod ou de la tâche) le droit de se connecter sous chaque rôle
partagé, et rien de plus :

```json
{
  "Effect": "Allow",
  "Action": "rds-db:connect",
  "Resource": [
    "arn:aws:rds-db:eu-west-3:123456789012:dbuser:db-ABCDEFGHIJKL01234/app_ro",
    "arn:aws:rds-db:eu-west-3:123456789012:dbuser:db-ABCDEFGHIJKL01234/app_rw"
  ]
}
```

L'identifiant est le *resource ID* de l'instance (`db-…`) ou du cluster
Aurora (`cluster-…`), pas son nom. Un `*` à la place du rôle donne tous les
rôles de l'instance, y compris ceux que la politique de pgate n'accorde à
personne : lister les rôles.

### 2. Côté PostgreSQL

```sql
CREATE ROLE app_ro LOGIN;
GRANT rds_iam TO app_ro;
```

Un rôle qui tient `rds_iam` ne se connecte plus par mot de passe : c'est le
but, et c'est aussi pourquoi le compte d'administration de la base garde le
sien, hors de pgate.

### 3. Côté `pgated`

```yaml
pgate:
  databases:
    app:
      host: app.cluster-abc123.eu-west-3.rds.amazonaws.com
      tls: verify-full
      tls_ca: /etc/pgate/aws-rds-global-bundle.pem
      auth: rds-iam          # scram par défaut
      aws_region: eu-west-3  # sinon la région de l'environnement de pgated
      roles:
        app_ro: {}           # plus de mot de passe
        app_rw: {}
```

- `auth` vaut pour tous les rôles de la base, comme `cert`.
- `host` est l'adresse de l'instance ou du cluster telle qu'AWS la donne, et
  `port` son port : le jeton est signé pour eux. Un alias DNS ou un tunnel
  devant la base le rendent invalide.
- `tls_ca` est le bundle des CA de RDS, que publie AWS
  (`global-bundle.pem`).
- Les identifiants AWS ne s'écrivent pas dans la configuration de pgate :
  `pgated` suit la chaîne standard d'AWS — variables d'environnement
  (`AWS_ACCESS_KEY_ID`…), profil partagé, identité web (IRSA sur EKS),
  identifiants de conteneur (ECS, EKS Pod Identity), rôle de l'instance
  (IMDS). Elle les renouvelle seule.
- La région est `aws_region`, sinon celle de cette même chaîne
  (`AWS_REGION`, profil, IMDS). C'est celle de la base, pas forcément celle
  où tourne `pgated`.

`pgated` refuse de démarrer si une base en `rds-iam` n'est pas en
`tls: verify-full`, n'a de région nulle part, ou si un de ses rôles porte un
`password`. Des identifiants AWS introuvables au démarrage ne l'arrêtent
pas : un avertissement, et la raison à la première session.

### 4. Vérifier

```sh
pgate db connect app --role app_ro
```

puis, dans la session, `SELECT current_user;`. Aucun secret de base n'a été
lu ; la piste d'audit porte `pg_session_start` comme pour toute session.

## Le jeton

C'est l'adresse de l'instance signée (SigV4, service `rds-db`) :
`host:port/?Action=connect&DBUser=<rôle>&X-Amz-…&X-Amz-Signature=…`. RDS le
demande à la place d'un mot de passe, en clair : `pgated` ne l'envoie que
sur une connexion TLS dont il vient de vérifier le certificat et le nom, et
c'est la seule chose qu'il accepte d'envoyer ainsi — une base en `scram` ou
en `cert` qui demande un mot de passe en clair reste refusée.

Il est signé pour une session, envoyé, oublié : `pgated` n'en garde aucun,
n'en met aucun en cache et n'en écrit aucun, ni dans ses logs ni dans la
piste d'audit. La signature est locale : aucun appel à AWS par session, hors
le renouvellement des identifiants.

## Quand ça ne marche pas

Le client lit `pgate could not log in to database "app" as role "app_ro"`,
sans détail. La cause est dans `pg_upstream_failed` :

| `error` de `pg_upstream_failed` | cause |
|---|---|
| `authentication: rds-iam: no AWS credentials: …` | la chaîne AWS n'a rien trouvé : rôle non attaché à l'instance, au pod ou à la tâche, IMDS injoignable, variables absentes. La base n'a pas été contactée. |
| `refused by the target: … PAM authentication failed for user "app_ro"` | RDS refuse le jeton : la politique IAM ne couvre pas ce rôle sur cette instance (*resource ID*, région, compte), l'authentification IAM n'est pas activée, `host` n'est pas l'adresse de l'instance, ou l'horloge de `pgated` est décalée |
| `authentication: the target asks role … for its password, not for a token` | le rôle n'a pas `rds_iam` sur la base |
| `TLS: …` | `tls_ca` n'est pas le bundle de RDS, ou `host` n'est pas le nom du certificat |

## Limites

- **Le jeton n'est vérifié qu'à l'ouverture.** Une session vit plus
  longtemps que ses quinze minutes ; c'est `pgated` qui coupe les sessions
  (verrou, groupe quitté, expiration du certificat utilisateur).
- **L'identité AWS de `pgated` vaut tous les rôles que sa politique IAM
  liste.** Qui la détient et peut joindre la base s'y connecte sans pgate :
  la restreindre aux instances de `pgated`, et garder la base hors d'atteinte
  du reste du réseau.
- **Débit.** AWS conseille de rester sous quelques centaines de nouvelles
  connexions par seconde en authentification IAM ; chaque session pgate en
  ouvre une.
- **Vu de la base, toutes les sessions d'un groupe sont le même rôle**,
  comme avec les autres méthodes : l'identité réelle est dans la piste
  d'audit de `pgated`.
- **RDS Proxy** entre `pgated` et la base : non vérifié.
- **Autres fournisseurs.** Cloud SQL et Azure ont chacun leur jeton ;
  `pgated` ne sait produire que celui de RDS. Le code est prêt à en recevoir
  d'autres (`TokenSource`), aucun n'est écrit.
- Vérifié contre une cible simulée qui demande le jeton comme le fait RDS,
  et contre des signatures SigV4 calculées à part ; pas encore contre une
  instance RDS réelle.
