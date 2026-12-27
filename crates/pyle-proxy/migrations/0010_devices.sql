CREATE TABLE pgate_devices (
    id TEXT PRIMARY KEY,
    sub TEXT NOT NULL,
    username TEXT NOT NULL,
    label TEXT NOT NULL,
    os TEXT NOT NULL,
    version TEXT NOT NULL,
    key_store TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'revoked')),
    enrolled_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
    tpm_attested BOOLEAN NOT NULL DEFAULT false,
    decided_by TEXT,
    decided_at TIMESTAMPTZ,
    reason TEXT
);
CREATE INDEX pgate_devices_subject ON pgate_devices(sub,status);

CREATE TABLE pgate_device_challenges (
    nonce BYTEA PRIMARY KEY CHECK(octet_length(nonce)=32),
    sub TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '90 seconds')
);
CREATE INDEX pgate_device_expiry ON pgate_device_challenges(expires_at);
ALTER TABLE pgate_sessions ADD COLUMN device_id TEXT;
CREATE INDEX pgate_sessions_device ON pgate_sessions(device_id) WHERE device_id IS NOT NULL;
