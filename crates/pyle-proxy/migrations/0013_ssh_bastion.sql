-- Support SSH bastion sessions and access requests alongside database ones.

ALTER TABLE pgate_sessions
    ADD COLUMN resource_kind text NOT NULL DEFAULT 'database';

ALTER TABLE pgate_access_requests
    ADD COLUMN resource_kind text NOT NULL DEFAULT 'database';

DROP INDEX IF EXISTS pgate_access_requests_pending;
CREATE UNIQUE INDEX pgate_access_requests_pending
    ON pgate_access_requests (sub, resource_kind, database, role) WHERE status = 'pending';
