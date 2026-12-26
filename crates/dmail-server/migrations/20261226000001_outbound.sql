-- Outbound mail delivery settings: direct MX delivery or an authenticated SMTP relay.

CREATE TABLE outbound_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    mode TEXT NOT NULL DEFAULT 'direct' CHECK (mode IN ('direct', 'relay')),
    relay_host TEXT,
    relay_port INTEGER CHECK (relay_port IS NULL OR (relay_port BETWEEN 1 AND 65535)),
    relay_tls TEXT NOT NULL DEFAULT 'starttls' CHECK (relay_tls IN ('starttls', 'implicit')),
    relay_username TEXT,
    relay_password_encrypted TEXT,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_by INTEGER REFERENCES admins(id) ON DELETE SET NULL
);

INSERT INTO outbound_settings (id) VALUES (1);
