-- Anti-abuse send limits, recipient/message/attachment caps, and managed Stalwart throttles.

CREATE TABLE antiabuse_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    max_sends_per_hour_per_user INTEGER NOT NULL DEFAULT 200 CHECK (max_sends_per_hour_per_user BETWEEN 1 AND 100000),
    max_sends_per_hour_per_domain INTEGER NOT NULL DEFAULT 1000 CHECK (max_sends_per_hour_per_domain BETWEEN 1 AND 100000),
    max_recipients INTEGER NOT NULL DEFAULT 50 CHECK (max_recipients BETWEEN 1 AND 1000),
    max_message_size_mb INTEGER NOT NULL DEFAULT 50 CHECK (max_message_size_mb BETWEEN 1 AND 100),
    max_attachment_size_mb INTEGER NOT NULL DEFAULT 10 CHECK (max_attachment_size_mb BETWEEN 1 AND 20),
    max_attachments INTEGER NOT NULL DEFAULT 10 CHECK (max_attachments BETWEEN 1 AND 50),
    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO antiabuse_settings (id) VALUES (1);
