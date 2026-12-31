-- Allow mail filters to apply one of the mailbox's custom labels.

CREATE TABLE mailbox_filters_new (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
    from_contains TEXT,
    to_contains TEXT,
    subject_contains TEXT,
    body_contains TEXT,
    action TEXT NOT NULL CHECK (action IN ('move', 'mark_read', 'star', 'delete', 'label')),
    target_mailbox TEXT,
    target_label_id INTEGER,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO mailbox_filters_new
    (id, account_id, name, enabled, from_contains, to_contains, subject_contains,
     body_contains, action, target_mailbox, created_at, updated_at)
SELECT id, account_id, name, enabled, from_contains, to_contains, subject_contains,
       body_contains, action, target_mailbox, created_at, updated_at
FROM mailbox_filters;

DROP TABLE mailbox_filters;
ALTER TABLE mailbox_filters_new RENAME TO mailbox_filters;

CREATE INDEX idx_mailbox_filters_account ON mailbox_filters (account_id);
CREATE INDEX idx_mailbox_filters_label ON mailbox_filters (account_id, target_label_id);
