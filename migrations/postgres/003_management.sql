BEGIN;
CREATE SCHEMA webos_management;
SET LOCAL search_path = pg_catalog, webos_management;

CREATE TABLE webos_management.am_role (name text PRIMARY KEY);
CREATE TABLE webos_management.am_permission (name text PRIMARY KEY);
CREATE TABLE webos_management.am_role_permission (
    role text REFERENCES am_role, permission text REFERENCES am_permission, PRIMARY KEY(role, permission)
);
CREATE TABLE webos_management.am_membership (
    subject text REFERENCES webos_identity.account ON DELETE CASCADE, role text REFERENCES am_role,
    PRIMARY KEY(subject, role)
);
CREATE TABLE webos_management.am_retained (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE
);
CREATE TABLE webos_management.am_retiring (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE
);
CREATE TABLE webos_management.am_avatar (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE,
    rgba bytea NOT NULL CHECK (octet_length(rgba)=16384)
);
CREATE TABLE webos_management.am_reset_code (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE,
    digest bytea NOT NULL UNIQUE CHECK(octet_length(digest)=32), expires bigint NOT NULL,
    generation bigint NOT NULL CHECK(generation>=0)
);
CREATE TABLE webos_management.am_audit (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY, at bigint NOT NULL, actor text NOT NULL,
    target text, operation text NOT NULL, outcome text NOT NULL
);
CREATE TABLE webos_management.am_bootstrap (
    singleton boolean PRIMARY KEY DEFAULT true CHECK(singleton), initial_subject text NOT NULL
);
CREATE TABLE webos_management.am_mail_setting (name text PRIMARY KEY);
CREATE TABLE webos_management.am_requested_mail (
    subject text REFERENCES webos_identity.account ON DELETE CASCADE, setting text REFERENCES am_mail_setting,
    PRIMARY KEY(subject, setting)
);
CREATE TABLE webos_management.am_reserved (name text PRIMARY KEY CHECK(name=lower(name)));

CREATE VIEW webos_management.accounts WITH (security_invoker=true) AS
SELECT subject, username, password_hash FROM webos_identity.account;
CREATE VIEW webos_management.account_policy WITH (security_invoker=true) AS
SELECT subject, disabled, generation FROM webos_identity.account;

INSERT INTO am_role VALUES ('administrator'), ('moderator');
INSERT INTO am_permission VALUES ('users.read'), ('users.suspend'), ('users.reset'), ('mail.manage'), ('retention.manage');
INSERT INTO am_role_permission SELECT 'administrator', name FROM am_permission;
INSERT INTO am_role_permission VALUES ('moderator','users.read');
INSERT INTO am_mail_setting VALUES ('mailbox'), ('send_local'), ('receive_external'), ('send_external');
INSERT INTO am_reserved VALUES ('admin'),('administrator'),('root'),('owner'),('system'),('sysadmin'),
    ('test'),('mail'),('mailops'),('mail-ops'),('postmaster'),('abuse'),('dmarc'),('noreply'),('no-reply'),
    ('mailerdaemon'),('support'),('help'),('security'),('billing'),('accounts'),('wallet'),('webmaster');

-- Lock registration during the backfill so every account receives its two defaults exactly once.
LOCK TABLE webos_identity.account IN SHARE ROW EXCLUSIVE MODE;
INSERT INTO am_requested_mail
    SELECT a.subject, m.name FROM webos_identity.account a CROSS JOIN am_mail_setting m
    WHERE m.name IN ('mailbox','receive_external');
CREATE FUNCTION webos_management.registration_policy() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $policy$
BEGIN
    IF EXISTS (SELECT FROM webos_management.am_reserved WHERE name=NEW.username) THEN
        RAISE EXCEPTION 'reserved WebOS username' USING ERRCODE='23514', CONSTRAINT='webos_reserved_username';
    END IF;
    INSERT INTO webos_management.am_requested_mail VALUES (NEW.subject,'mailbox'),(NEW.subject,'receive_external');
    RETURN NEW;
END;
$policy$;
REVOKE ALL ON FUNCTION webos_management.registration_policy() FROM PUBLIC;
CREATE TRIGGER webos_registration_policy AFTER INSERT ON webos_identity.account
    FOR EACH ROW EXECUTE FUNCTION webos_management.registration_policy();
-- A privilege change orders against any request which already checked the prior grant.
CREATE FUNCTION webos_management.lock_management_change() RETURNS trigger LANGUAGE plpgsql
SET search_path=pg_catalog AS $locking$
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    RETURN NULL;
END;
$locking$;
REVOKE ALL ON FUNCTION webos_management.lock_management_change() FROM PUBLIC;
CREATE TRIGGER order_role_change BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON am_membership
    FOR EACH STATEMENT EXECUTE FUNCTION webos_management.lock_management_change();
CREATE TRIGGER order_permission_change BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON am_role_permission
    FOR EACH STATEMENT EXECUTE FUNCTION webos_management.lock_management_change();
CREATE TRIGGER order_retirement BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON am_retiring
    FOR EACH STATEMENT EXECUTE FUNCTION webos_management.lock_management_change();
COMMIT;
