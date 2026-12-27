-- State shared by every pgated instance: who is locked, who was seen, which
-- sessions are open.

CREATE TABLE pgate_locks (
    sub        text PRIMARY KEY,
    username   text,
    reason     text NOT NULL,
    author     text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    -- NULL: until somebody unlocks.
    expires_at timestamptz
);

-- Identities that obtained a certificate: lets an administrator lock by user
-- name. `sub` is what a lock is keyed on.
CREATE TABLE pgate_identities (
    sub      text PRIMARY KEY,
    username text NOT NULL,
    seen_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pgate_identities_username ON pgate_identities (username);

-- Open sessions, one row per session, refreshed by the instance that holds
-- it. A row whose `seen_at` is old belongs to an instance that died.
CREATE TABLE pgate_sessions (
    id          text PRIMARY KEY,
    instance    text NOT NULL,
    sub         text NOT NULL,
    username    text NOT NULL,
    database    text NOT NULL,
    role        text NOT NULL,
    client_addr text NOT NULL,
    started_at  timestamptz NOT NULL,
    expires_at  timestamptz NOT NULL,
    seen_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX pgate_sessions_instance ON pgate_sessions (instance);
