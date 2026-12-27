CREATE TABLE pgate_scim_users (
    id TEXT PRIMARY KEY,
    external_id TEXT UNIQUE,
    sub TEXT NOT NULL UNIQUE,
    username TEXT NOT NULL,
    email TEXT,
    active BOOLEAN NOT NULL DEFAULT true,
    deleted_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX pgate_scim_users_username_active
    ON pgate_scim_users (lower(username))
    WHERE deleted_at IS NULL;

CREATE UNIQUE INDEX pgate_scim_users_email_active
    ON pgate_scim_users (lower(email))
    WHERE email IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE pgate_scim_groups (
    id TEXT PRIMARY KEY,
    external_id TEXT UNIQUE,
    display_name TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE pgate_scim_group_members (
    group_id TEXT NOT NULL REFERENCES pgate_scim_groups(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES pgate_scim_users(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, user_id)
);

CREATE INDEX pgate_scim_group_members_user ON pgate_scim_group_members (user_id);

-- Immutable mapping between external chat/IdP identities (e.g. Slack team_id+user_id,
-- Microsoft Teams tenant_id+aad_object_id) and canonical pgate OIDC subjects.
CREATE TABLE pgate_external_identities (
    provider TEXT NOT NULL CHECK (provider IN ('slack', 'teams')),
    tenant_id TEXT NOT NULL,
    external_user_id TEXT NOT NULL,
    sub TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (provider, tenant_id, external_user_id)
);

CREATE INDEX pgate_external_identities_sub ON pgate_external_identities (sub);
