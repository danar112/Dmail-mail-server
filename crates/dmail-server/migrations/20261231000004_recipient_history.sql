-- Per-mailbox recent recipient history for webmail compose suggestions.
-- Stored only in Dmail SQLite and scoped by Stalwart account id.

CREATE TABLE mailbox_recipient_history (
    account_id TEXT NOT NULL,
    email TEXT NOT NULL,
    name TEXT,
    last_used_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    use_count INTEGER NOT NULL DEFAULT 1 CHECK (use_count >= 1),
    PRIMARY KEY (account_id, email)
);

CREATE INDEX idx_mailbox_recipient_history_recent
    ON mailbox_recipient_history (account_id, last_used_at DESC, use_count DESC);
