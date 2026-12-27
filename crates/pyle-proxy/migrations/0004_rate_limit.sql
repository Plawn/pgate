-- Rate limit windows shared by every instance: one row per (scope, key),
-- counted until `expires_at`, then started again.
CREATE TABLE pgate_rate_limits (
    scope      text        NOT NULL,
    key        text        NOT NULL,
    count      bigint      NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (scope, key)
);

CREATE INDEX pgate_rate_limits_expires_at ON pgate_rate_limits (expires_at);
