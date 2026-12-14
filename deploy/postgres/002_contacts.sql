BEGIN;

CREATE TABLE contacts (
    low_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    high_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    requested_by BIGINT NOT NULL,
    accepted BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (low_id, high_id),
    CONSTRAINT contacts_order CHECK (low_id < high_id),
    CONSTRAINT contacts_requester CHECK (requested_by IN (low_id, high_id))
);

CREATE INDEX contacts_high_id ON contacts (high_id, low_id);

COMMIT;
