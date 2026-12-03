-- What following Keycloak needs: which identities hold a certificate, what
-- those certificates say, and which of it stopped being true.

-- Every group the unexpired certificates of an identity may carry, and when
-- the last of them expires. NULL: no certificate recorded.
ALTER TABLE pgate_identities
    ADD COLUMN groups          text[] NOT NULL DEFAULT '{}',
    ADD COLUMN cert_expires_at timestamptz;
CREATE INDEX pgate_identities_cert_expires_at ON pgate_identities (cert_expires_at);

-- Groups an identity was taken out of in Keycloak. Certificates issued up to
-- `withdrawn_at` are not believed when they name one of them.
CREATE TABLE pgate_withdrawals (
    sub          text PRIMARY KEY,
    groups       text[] NOT NULL,
    withdrawn_at timestamptz NOT NULL,
    -- End of the last certificate concerned.
    expires_at   timestamptz NOT NULL
);

-- Work only one instance does at a time (the Keycloak synchronization).
CREATE TABLE pgate_leases (
    name       text PRIMARY KEY,
    holder     text NOT NULL,
    expires_at timestamptz NOT NULL
);
