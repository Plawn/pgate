-- What the client of a session said it is in its startup message
-- (docs/audit.md): cut to 63 bytes, control characters replaced, chosen by
-- the client. NULL when it stated none, and for the rows written before.
ALTER TABLE pgate_sessions ADD COLUMN application_name text;
