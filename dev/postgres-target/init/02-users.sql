-- The users of the example project of examples/claude-code: what an agent is
-- asked to count there (docs/usage/claude-code.md). Three of five are active.
CREATE TABLE users (
    id         integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    email      text NOT NULL UNIQUE,
    active     boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO users (email, active) VALUES
    ('ada@example.com', true),
    ('grace@example.com', true),
    ('linus@example.com', false),
    ('margaret@example.com', true),
    ('ken@example.com', false);

GRANT SELECT ON users TO demo_ro, demo_rw, demo_cert;
GRANT INSERT, UPDATE, DELETE ON users TO demo_rw;
