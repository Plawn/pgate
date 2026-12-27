-- Active delegated certificates only. Issuance and revocations stay in audit.
CREATE TABLE pyle_delegations (
    serial text PRIMARY KEY,
    subject text NOT NULL,
    database_name text NOT NULL,
    role_name text NOT NULL,
    device_id text,
    expires_at bigint NOT NULL
);
CREATE INDEX pyle_delegations_expiry ON pyle_delegations(expires_at);
