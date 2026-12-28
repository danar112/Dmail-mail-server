-- Dmail-managed domain entries synced to Stalwart spam lookup lists.

CREATE TABLE antispam_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    list TEXT NOT NULL CHECK (list IN ('blocked', 'trusted')),
    domain TEXT NOT NULL,
    stalwart_id TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (list, domain),
    UNIQUE (stalwart_id)
);
