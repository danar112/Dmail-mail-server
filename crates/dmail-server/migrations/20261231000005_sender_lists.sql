-- Per-mailbox personal sender allow/deny lists compiled into the managed Sieve script.

CREATE TABLE mailbox_sender_lists (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    list TEXT NOT NULL CHECK (list IN ('allow', 'deny')),
    entry TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (account_id, list, entry)
);

CREATE INDEX idx_mailbox_sender_lists_account
    ON mailbox_sender_lists (account_id, list, id);
