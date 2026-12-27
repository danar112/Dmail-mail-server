-- Per-mailbox simple Sieve filters managed by Dmail.

CREATE TABLE mailbox_filters (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    from_contains TEXT,
    to_contains TEXT,
    subject_contains TEXT,
    body_contains TEXT,
    action TEXT NOT NULL CHECK (action IN ('move', 'mark_read', 'star', 'delete')),
    target_mailbox TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_mailbox_filters_account ON mailbox_filters (account_id);
