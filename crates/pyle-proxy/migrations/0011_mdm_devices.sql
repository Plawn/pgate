ALTER TABLE pgate_devices
    ADD COLUMN mdm_verified BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN mdm_serial TEXT,
    ADD COLUMN mdm_cert_fingerprint TEXT,
    ADD COLUMN posture_status TEXT NOT NULL DEFAULT 'unknown'
        CHECK (posture_status IN ('unknown', 'compliant', 'quarantined')),
    ADD COLUMN posture_reason TEXT,
    ADD COLUMN posture_checked_at TIMESTAMPTZ;

CREATE INDEX pgate_devices_mdm_serial
    ON pgate_devices (mdm_serial)
    WHERE mdm_serial IS NOT NULL;

-- Independent hardware posture table keyed by MDM serial so quarantine
-- persists across local device key rotations and pre-enrollment events.
CREATE TABLE pgate_mdm_posture (
    mdm_serial TEXT PRIMARY KEY,
    posture_status TEXT NOT NULL CHECK (posture_status IN ('compliant', 'quarantined')),
    posture_reason TEXT,
    observed_at TIMESTAMPTZ NOT NULL,
    event_version BIGINT NOT NULL DEFAULT 0,
    source TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Event ID deduplication for MDM posture webhooks (anti-replay).
CREATE TABLE pgate_mdm_events (
    event_id TEXT PRIMARY KEY,
    mdm_serial TEXT NOT NULL,
    received_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX pgate_mdm_events_received ON pgate_mdm_events (received_at);
