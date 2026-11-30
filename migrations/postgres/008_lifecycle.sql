BEGIN;

CREATE TABLE webos_management.am_mail_binding (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE RESTRICT,
    account_id text NOT NULL UNIQUE
);
CREATE TABLE webos_management.am_mail_creating (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE
);
CREATE TABLE webos_management.am_mail_projected (
    subject text PRIMARY KEY REFERENCES webos_management.am_mail_binding ON DELETE CASCADE
);
CREATE TABLE webos_management.am_applied_mail (
    subject text REFERENCES webos_management.am_mail_projected ON DELETE CASCADE,
    setting text REFERENCES webos_management.am_mail_setting, PRIMARY KEY(subject,setting)
);

CREATE SCHEMA webos_credit;
CREATE TABLE webos_credit.renewal_policy (
    enabled boolean PRIMARY KEY CHECK(enabled)
);
CREATE TABLE webos_credit.account_lifetime (
    subject text PRIMARY KEY REFERENCES webos_identity.account ON DELETE CASCADE,
    paid_through bigint NOT NULL,
    signup_pending boolean NOT NULL,
    decision_at bigint CHECK(decision_at>=paid_through)
);
CREATE FUNCTION webos_credit.new_account() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $new$
BEGIN
    IF EXISTS(TABLE webos_credit.renewal_policy) THEN
        INSERT INTO webos_credit.account_lifetime VALUES(NEW.subject,NEW.created+14400,true,NULL);
    END IF;
    RETURN NEW;
END;
$new$;
CREATE TRIGGER credit_on_registration AFTER INSERT ON webos_identity.account
 FOR EACH ROW EXECUTE FUNCTION webos_credit.new_account();

-- Retention and an outstanding renewal decision must have the same order.
CREATE TRIGGER order_retention BEFORE INSERT OR UPDATE OR DELETE OR TRUNCATE ON webos_management.am_retained
 FOR EACH STATEMENT EXECUTE FUNCTION webos_management.lock_management_change();
CREATE FUNCTION webos_credit.protect_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $guard$
BEGIN
    IF EXISTS(SELECT FROM webos_credit.account_lifetime WHERE subject=NEW.subject AND decision_at IS NOT NULL) THEN
        RAISE EXCEPTION 'Account renewal decision is pending' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$guard$;
CREATE TRIGGER retained_decision BEFORE INSERT OR UPDATE OF subject ON webos_management.am_retained
 FOR EACH ROW EXECUTE FUNCTION webos_credit.protect_decision();

-- Digest of the full normalized source, including session and policy facts.
-- Only the migration owner can claim this database's one-time transition.
CREATE TABLE webos_identity.legacy_import (
    singleton boolean PRIMARY KEY CHECK(singleton),
    source_digest bytea NOT NULL CHECK(octet_length(source_digest)=32),
    accepted_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_credit FROM PUBLIC;
REVOKE ALL ON SCHEMA webos_credit FROM PUBLIC;
COMMIT;
