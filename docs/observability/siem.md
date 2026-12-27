# Export SIEM

En complément de la sortie standard JSON et de la table d'audit PostgreSQL (`pgate.audit.store`), `pgated` peut diffuser en temps réel tous les événements `pgate::audit` vers un ou plusieurs collecteurs SIEM configurés sous `pgate.audit.siem`.

## Architecture non bloquante

- Chaque destination possède son propre canal borné (`4096` événements) et sa tâche asynchrone dédiée : une lenteur ou une panne du SIEM ne bloque **jamais** les sessions SQL ni l'API de contrôle.
- Les événements perdus (saturation, échec après retries ou rejets `partialSuccess` OTLP) incrémentent le compteur Prometheus `pgate_audit_dropped_total`.
- À l'arrêt gracieux de `pgated`, les lots en vol sont vidangés proprement (jusqu'à 5 secondes) avant la fermeture du processus.
- Toutes les URL HTTP exigent `https://` (exception loopback en développement).
- La sévérité est préservée (`WARN` pour les événements `*_refused`, `*_locked`, `*_quarantined`, `*_revoked`, `*_killed` ; `INFO` pour les autres).

## Sinks supportés

### 1. Splunk HEC (`splunk_hec`)

Envoie des événements NDJSON au format natif Splunk HTTP Event Collector avec `Authorization: Splunk <token>` :

```yaml
pgate:
  audit:
    siem:
      - type: splunk_hec
        url: "https://splunk.internal:8088/services/collector/event"
        token: "${SPLUNK_HEC_TOKEN}"
        source: pgated
        sourcetype: _json
        batch_size: 100
        flush_interval_secs: 2
```

### 2. OpenTelemetry Logs (`otlp`)

Exporte en HTTP/JSON vers `/v1/logs` et inspecte `partialSuccess.rejectedLogRecords` (entier JSON ou chaîne décimale Protobuf-JSON) :

```yaml
pgate:
  audit:
    siem:
      - type: otlp
        url: "https://otel-collector.internal:4318/v1/logs"
        auth_header: Authorization
        auth_token: "Bearer ${OTLP_TOKEN}"
        service_name: pgated
        batch_size: 100
        flush_interval_secs: 2
```

### 3. Webhook JSON par lots (`http_batch`)

Compatible Datadog Logs API, Elastic ou tout collecteur JSON :

```yaml
pgate:
  audit:
    siem:
      - type: http_batch
        url: "https://http-intake.logs.datadoghq.eu/api/v2/logs"
        auth_header: DD-API-KEY
        auth_token: "${DD_API_KEY}"
        batch_size: 100
        flush_interval_secs: 2
```

### 4. Syslog RFC 5424 sur TLS (`syslog_tls`)

Cadrage par comptage d'octets RFC 6587, `ca_cert` obligatoire, reconnexion automatique sur erreur d'écriture ou timeout :

```yaml
pgate:
  audit:
    siem:
      - type: syslog_tls
        host: syslog.internal
        port: 6514
        ca_cert: /etc/pgated/syslog-ca.pem
        app_name: pgated
        timeout_secs: 5
```
