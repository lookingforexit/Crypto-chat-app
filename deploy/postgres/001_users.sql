BEGIN;

CREATE TABLE users (
    id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    login VARCHAR(32) COLLATE "C" NOT NULL UNIQUE,
    salt BYTEA NOT NULL,
    password_hash BYTEA NOT NULL,
    iterations INTEGER NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT users_login_format CHECK (login ~ '^[a-z0-9_]{3,32}$'),
    CONSTRAINT users_salt_size CHECK (octet_length(salt) = 16),
    CONSTRAINT users_hash_size CHECK (octet_length(password_hash) = 32),
    CONSTRAINT users_iterations CHECK (iterations BETWEEN 600000 AND 1000000)
);

COMMIT;
