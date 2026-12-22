-- Dead Man's Switch schema. All access goes through parameterized queries in db.py / blueprints.
DROP TABLE IF EXISTS switches;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    username         TEXT    NOT NULL UNIQUE,
    password_hash    TEXT    NOT NULL,
    role             TEXT    NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    totp_secret_enc  TEXT    NOT NULL,            -- Fernet-encrypted base32 TOTP secret
    totp_confirmed   INTEGER NOT NULL DEFAULT 0,
    totp_last_step   INTEGER NOT NULL DEFAULT 0,  -- last accepted TOTP time-step (replay protection)
    session_epoch    INTEGER NOT NULL DEFAULT 0,  -- bumped on logout: old session cookies stop working
    created_at       TEXT    NOT NULL
);

CREATE TABLE switches (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id        INTEGER NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
    message_enc    TEXT,                          -- Fernet-encrypted sealed message (the encrypted field)
    contact_name   TEXT,
    contact_email  TEXT,
    interval_days  INTEGER NOT NULL DEFAULT 7 CHECK (interval_days IN (1, 3, 7, 14, 30)),
    last_checkin   TEXT    NOT NULL,
    released_at    TEXT
);
