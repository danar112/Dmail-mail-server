-- Mailbox user sessions, Dmail web TOTP, recovery codes, and login lockout.

CREATE TABLE mailbox_sessions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    email TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    verified INTEGER NOT NULL DEFAULT 0 CHECK (verified IN (0, 1)),
    app_password_id TEXT,
    app_password_encrypted TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    last_seen_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at TEXT NOT NULL,
    revoked_at TEXT
);

CREATE INDEX idx_mailbox_sessions_token ON mailbox_sessions (token_hash, revoked_at, expires_at);
CREATE INDEX idx_mailbox_sessions_account ON mailbox_sessions (account_id);

CREATE TABLE mailbox_totp (
    account_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    totp_secret TEXT NOT NULL,
    enabled_at TEXT,
    last_step INTEGER,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE TABLE mailbox_recovery_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    account_id TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (account_id, code_hash)
);

CREATE INDEX idx_mailbox_recovery_codes_account ON mailbox_recovery_codes (account_id);

CREATE TABLE mailbox_login_security (
    email TEXT PRIMARY KEY,
    failed_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
