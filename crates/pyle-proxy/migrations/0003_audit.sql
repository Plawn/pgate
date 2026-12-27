-- The audit trail: certificates, sessions, refusals, locks and, for the
-- databases that ask for it, statements. Written by every instance, dropped
-- after `pgate.audit.retention_days`.
CREATE TABLE pgate_audit (
    id       bigserial PRIMARY KEY,
    at       timestamptz NOT NULL,
    -- The pgated instance that saw the event.
    instance text NOT NULL,
    event    text NOT NULL,
    sub      text,
    username text,
    session  text,
    database text,
    -- Everything else the event says: role, addresses, reasons, counts.
    detail   jsonb NOT NULL
);
CREATE INDEX pgate_audit_at ON pgate_audit (at);
CREATE INDEX pgate_audit_sub ON pgate_audit (sub, at);
CREATE INDEX pgate_audit_username ON pgate_audit (username, at);
CREATE INDEX pgate_audit_session ON pgate_audit (session) WHERE session IS NOT NULL;
