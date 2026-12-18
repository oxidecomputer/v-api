-- A mapper does not activate at or after this time
ALTER TABLE mapper ADD COLUMN expires_at TIMESTAMPTZ NULL;
