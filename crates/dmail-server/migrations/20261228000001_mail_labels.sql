-- Per-mailbox label definitions mapped to Stalwart email keyword atoms.

CREATE TABLE mailbox_labels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    name_key TEXT NOT NULL,
    keyword TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (account_id, name_key),
    UNIQUE (keyword)
);

CREATE INDEX idx_mailbox_labels_account ON mailbox_labels (account_id, id);
