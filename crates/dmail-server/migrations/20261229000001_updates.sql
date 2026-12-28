-- Update policy, cached GitHub release state, and update run history.
-- Dmail checks stable releases through GitHub's API and verifies signed release
-- manifests; actual Docker execution is delegated to host-side dmail-updater.

CREATE TABLE update_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    mode TEXT NOT NULL DEFAULT 'notify_only' CHECK (mode IN ('notify_only', 'auto_apply')),
    check_interval_hours INTEGER NOT NULL DEFAULT 6 CHECK (check_interval_hours BETWEEN 1 AND 168),
    maintenance_start_hour INTEGER NOT NULL DEFAULT 3 CHECK (maintenance_start_hour BETWEEN 0 AND 23),
    maintenance_end_hour INTEGER NOT NULL DEFAULT 5 CHECK (maintenance_end_hour BETWEEN 0 AND 23),
    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    CHECK (maintenance_start_hour != maintenance_end_hour)
);

INSERT INTO update_policy (id) VALUES (1);

CREATE TABLE update_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    etag TEXT,
    last_checked_at TEXT,
    last_check_status TEXT,
    last_check_error TEXT,
    backoff_until TEXT,
    latest_version TEXT,
    latest_tag TEXT,
    latest_name TEXT,
    latest_release_url TEXT,
    latest_published_at TEXT,
    latest_notes TEXT,
    latest_manifest_json TEXT,
    latest_manifest_asset_url TEXT,
    latest_manifest_sha256_url TEXT,
    latest_manifest_signature_url TEXT,
    latest_eligible INTEGER NOT NULL DEFAULT 0 CHECK (latest_eligible IN (0, 1)),
    latest_ineligibility_reason TEXT,
    latest_verified_at TEXT,
    notified_version TEXT,
    banner_dismissed_version TEXT,
    last_auto_apply_version TEXT,
    last_auto_apply_at TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO update_state (id) VALUES (1);

CREATE TABLE update_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_version TEXT NOT NULL,
    to_version TEXT NOT NULL,
    trigger TEXT NOT NULL CHECK (trigger IN ('manual', 'auto')),
    status TEXT NOT NULL CHECK (status IN ('requested', 'running', 'success', 'failed', 'rolled_back', 'rejected')),
    image_digest TEXT,
    manifest_json TEXT,
    signature_verified INTEGER NOT NULL DEFAULT 0 CHECK (signature_verified IN (0, 1)),
    rollback_attempted INTEGER NOT NULL DEFAULT 0 CHECK (rollback_attempted IN (0, 1)),
    rollback_succeeded INTEGER CHECK (rollback_succeeded IN (0, 1)),
    started_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at TEXT,
    duration_ms INTEGER,
    error TEXT,
    created_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
);

CREATE INDEX idx_update_runs_started_at ON update_runs (started_at);
CREATE INDEX idx_update_runs_status ON update_runs (status);
