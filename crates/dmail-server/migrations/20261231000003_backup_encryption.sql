-- Optional client-side backup encryption settings.

ALTER TABLE backup_settings ADD COLUMN encryption_enabled INTEGER NOT NULL DEFAULT 0 CHECK (encryption_enabled IN (0, 1));
ALTER TABLE backup_settings ADD COLUMN encryption_key_encrypted TEXT;
