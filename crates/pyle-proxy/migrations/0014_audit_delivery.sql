-- Optional crash-safe delivery. Unspooled writes keep a NULL delivery id.
ALTER TABLE pgate_audit ADD COLUMN delivery_id text;
CREATE UNIQUE INDEX pgate_audit_delivery ON pgate_audit (delivery_id)
    WHERE delivery_id IS NOT NULL;
