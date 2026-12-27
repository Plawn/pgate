# Bastion SSH

Une fois connecté, lister les hôtes visibles puis choisir un compte système.
Les commandes suivantes supposent un hôte `web-01` et le compte `ubuntu`.

```sh
pyle ssh ls
pyle ssh connect web-01 --login ubuntu
pyle ssh connect web-01 --login ubuntu -- hostname
pyle ssh connect web-01 --login ubuntu -L 127.0.0.1:15432:db.internal:5432
pyle ssh config
```

Le compte implicite est possible si un seul login est autorisé. Une redirection
exige à la fois la permission sur **ce login** et une destination autorisée
sur cet hôte. L’API liste les comptes correspondants dans `forwarding_logins`.
L’autorisation effective est contrôlée par le bastion à chaque ouverture.

La commande `config` imprime un bloc pour OpenSSH et prépare les fichiers de
clé, certificat court et hôtes connus. Relire le bloc avant intégration.
Pour utiliser le motif `Host *.pyle`, donner à OpenSSH un alias correspondant
et passer le couple login et hôte comme utilisateur SSH.

```sh
pyle ssh config > "$HOME/.ssh/pyle.conf"
ssh -F "$HOME/.ssh/pyle.conf" -l ubuntu@web-01 web-01.pyle
```

Renouveler les fichiers après expiration. Ne pas désactiver le contrôle
de clé d’hôte. Vérifier la clé du bastion auprès de l’administrateur avant
la première connexion et à chaque rotation.

## Rotation

- **CA utilisateur**. Distribuer la nouvelle clé publique dans
  `pyle.ssh.user_ca.trusted` sur toutes les instances. Basculer la clé
  de signature en gardant la précédente parmi les clés de confiance.
  Retirer l’ancienne après expiration des certificats émis avant la bascule.
- **CA amont**. Ajouter la nouvelle clé publique à `TrustedUserCAKeys`
  sur les cibles, basculer `pyle.ssh.upstream_ca.key`, puis retirer l’ancienne
  après expiration des derniers certificats. Vérifier les principaux autorisés.
- **Clés d’hôte**. Distribuer les nouvelles empreintes ou clés de confiance
  avant de basculer les hôtes et de régénérer les fichiers clients.
  Prévoir des clés Ed25519 ou ECDSA. La fonctionnalité RSA de russh est exclue.

## Portée de la qualification

| Parcours | Vérification |
|---|---|
| Client OpenSSH système vers le bastion natif | Certificat court, clé d’hôte erronée refusée, commande et shell sans PTY, transfert `-W` permis ou refusé, fermeture du transfert à la révocation. |
| Client Rust vers le bastion | Commande, redirection, refus du login root et révocation. |
| Serveur en aval | Serveur de test russh et serveur OpenSSH dans un conteneur Alpine. Les deux utilisent une CA amont éphémère. |
| Client et serveur OpenSSH | Commande, shell avec PTY, export asciinema v2 du terminal depuis les segments stockés dans MinIO, refus d’une mauvaise clé de bastion, redirection autorisée ou refusée et révocation du tunnel. |
| Transferts et Git | Envoi et retour d’un fichier binaire avec SCP classique (`scp -O`) et rsync, puis push et clonage Git via SSH. Les trois parcours comparent les octets reçus au fichier de départ. |
| Limites | Usage prolongé à qualifier. Le bastion ne relaie pas le sous-système SFTP, également utilisé par les clients SCP récents. |

Les deux parcours avec cible simulée se lancent avec
`cargo test --locked -p pyle-proxy --test ssh_bastion` sur Unix avec
le programme `ssh` installé.


Pour le parcours OpenSSH complet, depuis la racine du dépôt sur Unix avec
Docker, OpenSSH (dont `scp -O`), Git et rsync installés, utiliser le bucket
de test avec Object Lock. Les sorties de commande peuvent contenir des
données transférées. Employer uniquement des fichiers synthétiques.

```sh
docker compose up -d --wait minio
dev/minio-bucket.sh
docker build -t pyle-openssh-test:local tests/e2e/openssh
python3 scripts/integration-tests.py openssh
```

Le test publie le serveur uniquement sur une adresse de boucle locale.
Le conteneur ne reçoit que la clé publique de la CA de test.
