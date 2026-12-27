-- Per-mailbox vacation auto-reply settings compiled into the managed Sieve script.

CREATE TABLE mailbox_vacation (
    account_id TEXT PRIMARY KEY,
    enabled INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    subject TEXT,
    text_body TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
