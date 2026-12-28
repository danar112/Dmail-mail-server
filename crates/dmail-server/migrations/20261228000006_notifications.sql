-- Failure notification settings, cooldown state, and delivery history.

CREATE TABLE notification_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    email_enabled INTEGER NOT NULL DEFAULT 0 CHECK (email_enabled IN (0, 1)),
    email_recipient TEXT,
    email_sender TEXT,
    webhook_enabled INTEGER NOT NULL DEFAULT 0 CHECK (webhook_enabled IN (0, 1)),
    webhook_url TEXT,
    webhook_secret_encrypted TEXT,
    disk_low_percent INTEGER NOT NULL DEFAULT 10 CHECK (disk_low_percent BETWEEN 1 AND 99),
    certificate_expiry_days INTEGER NOT NULL DEFAULT 14 CHECK (certificate_expiry_days BETWEEN 1 AND 90),
    queue_high_threshold INTEGER NOT NULL DEFAULT 100 CHECK (queue_high_threshold BETWEEN 1 AND 100000),
    cooldown_minutes INTEGER NOT NULL DEFAULT 60 CHECK (cooldown_minutes BETWEEN 1 AND 1440),
    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO notification_settings (id) VALUES (1);

CREATE TABLE notification_states (
    event_type TEXT PRIMARY KEY,
    last_notified_at TEXT NOT NULL,
    last_status TEXT NOT NULL CHECK (last_status IN ('success', 'failed')),
    last_error TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE notification_deliveries (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_type TEXT NOT NULL,
    channel TEXT NOT NULL CHECK (channel IN ('email', 'webhook')),
    status TEXT NOT NULL CHECK (status IN ('success', 'failed')),
    attempts INTEGER NOT NULL,
    error TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    finished_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_notification_deliveries_created_at ON notification_deliveries (created_at);
