-- Backup settings and run history.
-- Stalwart stores mail data and blobs; Dmail snapshots its own SQLite database.
-- S3-compatible targets are the same endpoint/bucket used by Stalwart's native backup.

CREATE TABLE backup_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    target TEXT NOT NULL DEFAULT 'local' CHECK (target IN ('local', 's3')),
    schedule_hours INTEGER NOT NULL DEFAULT 6 CHECK (schedule_hours BETWEEN 1 AND 168),
    retention_count INTEGER NOT NULL DEFAULT 28 CHECK (retention_count BETWEEN 1 AND 365),
    s3_endpoint TEXT,
    s3_region TEXT NOT NULL DEFAULT 'us-east-1',
    s3_bucket TEXT,
    s3_prefix TEXT NOT NULL DEFAULT 'dmail/',
    s3_access_key TEXT,
    s3_secret_key_encrypted TEXT,
    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO backup_settings (id) VALUES (1);

CREATE TABLE backup_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger TEXT NOT NULL CHECK (trigger IN ('manual', 'schedule')),
    target TEXT NOT NULL CHECK (target IN ('local', 's3')),
    status TEXT NOT NULL DEFAULT 'running' CHECK (status IN ('running', 'success', 'failed')),
    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at TEXT,
    duration_ms INTEGER,
    stalwart_backup_name TEXT,
    stalwart_artifact TEXT,
    stalwart_size_bytes INTEGER,
    sqlite_backup_name TEXT,
    sqlite_artifact TEXT,
    sqlite_size_bytes INTEGER,
    error TEXT,
    artifact_pruned_at TEXT,
    created_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
);

CREATE INDEX idx_backup_runs_started_at ON backup_runs (started_at);
CREATE INDEX idx_backup_runs_status ON backup_runs (status);
