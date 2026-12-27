-- Per-instance monotonic sequence so a stale reconciliation snapshot never
-- deletes a session opened concurrently after the snapshot was taken.
ALTER TABLE pgate_sessions ADD COLUMN instance_seq bigint NOT NULL DEFAULT 0;

-- Persistent kill requests: NOTIFY wakes the owning instance immediately,
-- and reconnect / periodic resync apply any request whose notification was missed.
CREATE TABLE pgate_session_kills (
    session_id   text PRIMARY KEY,
    author       text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT now()
);
