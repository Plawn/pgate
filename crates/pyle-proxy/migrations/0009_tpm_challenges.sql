CREATE TABLE pgate_tpm_challenges (
    nonce BYTEA PRIMARY KEY CHECK (octet_length(nonce) = 32),
    subject TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL DEFAULT (now() + interval '90 seconds')
);
CREATE INDEX pgate_tpm_expiry ON pgate_tpm_challenges (expires_at);
