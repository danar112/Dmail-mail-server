-- Webmail density and keyboard shortcut preferences.

ALTER TABLE mailbox_preferences
    ADD COLUMN density TEXT NOT NULL DEFAULT 'comfortable'
    CHECK (density IN ('comfortable', 'compact'));

ALTER TABLE mailbox_preferences
    ADD COLUMN keyboard_shortcuts INTEGER NOT NULL DEFAULT 1
    CHECK (keyboard_shortcuts IN (0, 1));
