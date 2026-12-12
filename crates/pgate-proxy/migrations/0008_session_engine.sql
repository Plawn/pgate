ALTER TABLE pgate_sessions
    ADD COLUMN engine text NOT NULL DEFAULT 'postgres',
    ADD COLUMN protocol text NOT NULL DEFAULT 'postgres';
