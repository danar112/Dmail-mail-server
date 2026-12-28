-- Configurable authentication and password policy defaults.

CREATE TABLE security_policy (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    admin_session_hours INTEGER NOT NULL DEFAULT 12 CHECK (admin_session_hours BETWEEN 1 AND 168),
    admin_idle_minutes INTEGER NOT NULL DEFAULT 30 CHECK (admin_idle_minutes BETWEEN 5 AND 1440),
    admin_max_failed_attempts INTEGER NOT NULL DEFAULT 5 CHECK (admin_max_failed_attempts BETWEEN 1 AND 20),
    admin_lockout_minutes INTEGER NOT NULL DEFAULT 15 CHECK (admin_lockout_minutes BETWEEN 1 AND 1440),
    mailbox_session_hours INTEGER NOT NULL DEFAULT 12 CHECK (mailbox_session_hours BETWEEN 1 AND 168),
    mailbox_idle_minutes INTEGER NOT NULL DEFAULT 30 CHECK (mailbox_idle_minutes BETWEEN 5 AND 1440),
    mailbox_max_failed_attempts INTEGER NOT NULL DEFAULT 5 CHECK (mailbox_max_failed_attempts BETWEEN 1 AND 20),
    mailbox_lockout_minutes INTEGER NOT NULL DEFAULT 15 CHECK (mailbox_lockout_minutes BETWEEN 1 AND 1440),
    min_admin_password_length INTEGER NOT NULL DEFAULT 12 CHECK (min_admin_password_length BETWEEN 8 AND 128),
    min_mailbox_password_length INTEGER NOT NULL DEFAULT 12 CHECK (min_mailbox_password_length BETWEEN 8 AND 128),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

INSERT INTO security_policy (id) VALUES (1);
