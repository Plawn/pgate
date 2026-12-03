-- Demo target: the two shared roles the dev policy maps Keycloak groups onto.
-- Dev-only passwords; they match the defaults of application.yaml.
CREATE ROLE demo_ro LOGIN PASSWORD 'demo_ro';
CREATE ROLE demo_rw LOGIN PASSWORD 'demo_rw';
-- No password: reached by certificate only (see pg_hba.conf).
CREATE ROLE demo_cert LOGIN;

CREATE TABLE widgets (
    id   integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL
);
INSERT INTO widgets (name) VALUES ('sprocket'), ('gear'), ('flange');

GRANT CONNECT ON DATABASE demo TO demo_ro, demo_rw, demo_cert;
GRANT USAGE ON SCHEMA public TO demo_ro, demo_rw, demo_cert;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO demo_ro, demo_rw, demo_cert;
GRANT INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO demo_rw;
