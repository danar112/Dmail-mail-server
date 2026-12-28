-- Webmail preference for grouping messages by conversation in the message list.

ALTER TABLE mailbox_preferences
    ADD COLUMN group_threads INTEGER NOT NULL DEFAULT 1
    CHECK (group_threads IN (0, 1));
