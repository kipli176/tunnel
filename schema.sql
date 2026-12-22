CREATE TABLE tunnels (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    slot        INT NOT NULL UNIQUE CHECK (slot BETWEEN 1 AND 100),
    name        TEXT NOT NULL UNIQUE,
    protocol    TEXT NOT NULL CHECK (protocol IN ('sstp', 'wireguard', 'l2tp')),
    password    TEXT,
    public_key  TEXT UNIQUE,
    target_port INT NOT NULL CHECK (target_port BETWEEN 1 AND 65535),
    enabled     BOOLEAN NOT NULL DEFAULT TRUE,
    online      BOOLEAN NOT NULL DEFAULT FALSE,
    expires_at  TIMESTAMPTZ NOT NULL
);
