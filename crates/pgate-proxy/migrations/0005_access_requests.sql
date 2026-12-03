-- Access for a time, on request (docs/access-requests.md). One row per
-- request; an approved one whose `expires_at` is ahead is a grant.

CREATE TABLE pgate_access_requests (
    id             text PRIMARY KEY,
    sub            text NOT NULL,
    username       text NOT NULL,
    database       text NOT NULL,
    role           text NOT NULL,
    -- The groups of the requester that let them ask.
    groups         text[] NOT NULL,
    reason         text NOT NULL,
    ttl_secs       bigint NOT NULL CHECK (ttl_secs > 0),
    status         text NOT NULL DEFAULT 'pending'
                   CHECK (status IN ('pending', 'approved', 'denied', 'expired')),
    requested_at   timestamptz NOT NULL DEFAULT now(),
    decided_by     text,
    decided_by_sub text,
    decided_at     timestamptz,
    decision_note  text,
    -- Set at approval: decided_at + ttl_secs.
    expires_at     timestamptz,
    CHECK (status = 'pending' OR (decided_by IS NOT NULL AND decided_at IS NOT NULL)),
    CHECK (status NOT IN ('approved', 'expired') OR expires_at IS NOT NULL)
);
-- One open question per role: asking twice is the same request.
CREATE UNIQUE INDEX pgate_access_requests_pending
    ON pgate_access_requests (sub, database, role) WHERE status = 'pending';
CREATE INDEX pgate_access_requests_sub ON pgate_access_requests (sub, requested_at);
CREATE INDEX pgate_access_requests_status ON pgate_access_requests (status, expires_at);
