# Worker PostgreSQL pour un réseau privé

Prototype facultatif. Pour chaque base, un port dédié sur `pyled` accepte
les connexions sortantes d'un seul certificat worker. Le worker connaît
une adresse PostgreSQL fixe. Seule une demande de démarrage TLS PostgreSQL
déclenche une connexion à cette adresse. Les certificats de l'utilisateur,
les mots de passe et les règles restent sur la passerelle. Le worker voit
l'adresse de la base, les connexions, leur durée et le volume échangé.

## Enrôlement

Générer deux paires de clés séparées, une par côté, avec une CA dédiée.
Le certificat de passerelle doit convenir à TLS serveur et porter le nom
DNS configuré. Celui du worker doit convenir à TLS client. Échanger les
certificats publics par un canal d'administration vérifié, garder les
clés privées sur leur machine et limiter leur lecture au compte de service.
Les deux côtés vérifient la chaîne et le certificat terminal attendu.
Le canal utilise TLS 1.3. Utiliser des paires et ports distincts par réseau.

Sur la passerelle, compléter la cible existante en gardant ses rôles et
sa configuration TLS PostgreSQL. `host` désigne toujours le serveur
PostgreSQL dont le nom doit figurer dans le certificat de la base.

```yaml
pyle:
  databases:
    demo:
      host: db.internal.example
      port: 5432
      tls: verify-full
      tls_ca: /etc/pyle/database-ca.pem
      worker:
        listen: 10.1.0.2:7443
        tls:
          certificate: /etc/pyle/gateway.pem
          private_key: /etc/pyle/gateway.key
          peer_ca: /etc/pyle/worker-ca.pem
          peer_certificate: /etc/pyle/worker.pem
```

Dans le réseau privé, lancer `pyled worker /etc/pyle/worker.yaml` avec ce
fichier autonome. Les adresses de connexion sont des IP et ports explicites.

```yaml
gateway: 10.1.0.2:7443
gateway_name: gateway.example
postgres: 10.2.0.7:5432
tls:
  certificate: /etc/pyle/worker.pem
  private_key: /etc/pyle/worker.key
  peer_ca: /etc/pyle/worker-ca.pem
  peer_certificate: /etc/pyle/gateway.pem
```

Limiter les sorties réseau du worker à ces deux adresses et le port
d'entrée de la passerelle au réseau prévu. Le TLS interne reste vérifié
par la passerelle jusqu'à PostgreSQL. Aucun repli direct en cas de panne.
Les bases sans `worker` gardent leur chemin habituel.

## Exploitation et limites

- Le worker maintient quatre emplacements, avec une connexion par session.
  Une annulation PostgreSQL demande un emplacement supplémentaire. À saturation
  une ouverture ou une annulation peut dépasser le délai configuré.
- `worker_selected` indique l'adresse et la cible du worker choisi.
  `worker_refused` signale une identité inattendue après négociation TLS.
  Les événements de session restent ceux de la passerelle.
- Pour révoquer, bloquer le port, fermer les sessions concernées et retirer
  l'ancienne empreinte en déployant un nouveau certificat attendu. Pour
  tourner les clés, arrêter le worker, remplacer certificats et clés, puis
  redémarrer les deux processus. Les fichiers sont chargés au démarrage.
  Les sessions interrompues doivent se reconnecter.
- Le test `cargo test -p pyle-proxy --test worker` utilise deux connexions
  TLS locales et une cible PostgreSQL simulée. La validation sur deux réseaux
  réels, la haute disponibilité et la rotation à chaud restent à faire.
