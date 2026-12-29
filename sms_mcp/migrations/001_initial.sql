-- Initial schema for persistent SMS/iMessage storage and full-text search.

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    idempotency_key TEXT UNIQUE,
    content_hash TEXT NOT NULL,
    sender TEXT,
    sender_normalized TEXT,
    text TEXT NOT NULL,
    redacted INTEGER NOT NULL DEFAULT 0,
    received_at TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT 'webhook'
);

CREATE INDEX IF NOT EXISTS idx_messages_received_at
    ON messages(received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_messages_sender_received
    ON messages(sender_normalized, received_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_messages_content_hash_received
    ON messages(content_hash, received_at DESC);

CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
    sender,
    text,
    content='messages',
    content_rowid='id',
    tokenize='unicode61'
);

CREATE TRIGGER IF NOT EXISTS messages_ai AFTER INSERT ON messages BEGIN
    INSERT INTO messages_fts(rowid, sender, text)
    VALUES (new.id, COALESCE(new.sender, ''), new.text);
END;

CREATE TRIGGER IF NOT EXISTS messages_ad AFTER DELETE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, sender, text)
    VALUES ('delete', old.id, COALESCE(old.sender, ''), old.text);
END;

CREATE TRIGGER IF NOT EXISTS messages_au AFTER UPDATE ON messages BEGIN
    INSERT INTO messages_fts(messages_fts, rowid, sender, text)
    VALUES ('delete', old.id, COALESCE(old.sender, ''), old.text);
    INSERT INTO messages_fts(rowid, sender, text)
    VALUES (new.id, COALESCE(new.sender, ''), new.text);
END;
