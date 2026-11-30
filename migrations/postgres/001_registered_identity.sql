-- Apply once as the database migration owner. Each database serves a single issuer.
BEGIN;
CREATE SCHEMA webos_identity;
CREATE TABLE webos_identity.authority (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    version integer NOT NULL CHECK (version = 1),
    origin text NOT NULL,
    key_thumbprint text NOT NULL CHECK (key_thumbprint ~ '^[A-Za-z0-9_-]{43}$')
);
CREATE TABLE webos_identity.account (
    subject text PRIMARY KEY,
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z][a-z0-9]{2,27}$'),
    password_hash text NOT NULL,
    created bigint NOT NULL,
    disabled boolean NOT NULL DEFAULT false,
    generation bigint NOT NULL DEFAULT 0 CHECK (generation >= 0)
);
CREATE TABLE webos_identity.registered_session (
    token_digest text PRIMARY KEY CHECK (token_digest ~ '^[A-Za-z0-9_-]{43}$'),
    sid uuid NOT NULL UNIQUE,
    subject text NOT NULL REFERENCES webos_identity.account ON DELETE CASCADE,
    account_generation bigint NOT NULL CHECK (account_generation >= 0),
    deadline bigint NOT NULL,
    key_x text NOT NULL CHECK (key_x ~ '^[A-Za-z0-9_-]{43}$'),
    key_y text NOT NULL CHECK (key_y ~ '^[A-Za-z0-9_-]{43}$')
);
CREATE INDEX session_deadline ON webos_identity.registered_session(deadline);
CREATE INDEX session_subject ON webos_identity.registered_session(subject);
COMMIT;
