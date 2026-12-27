-- Per-mailbox web preferences.

CREATE TABLE mailbox_preferences (
    account_id TEXT PRIMARY KEY,
    theme TEXT NOT NULL DEFAULT 'system' CHECK (theme IN ('system', 'light', 'dark')),
    language TEXT NOT NULL DEFAULT 'en' CHECK (language IN ('en')),
    timezone TEXT,
    signature TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
