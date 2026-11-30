BEGIN;
LOCK TABLE webos_identity.account IN SHARE ROW EXCLUSIVE MODE;

-- Long-lived documents and signed approvals can continue referencing a retired subject.
CREATE TABLE webos_identity.subject (
    subject text PRIMARY KEY
);
INSERT INTO webos_identity.subject SELECT subject FROM webos_identity.account;
ALTER TABLE webos_identity.account ADD CONSTRAINT registered_subject
    FOREIGN KEY(subject) REFERENCES webos_identity.subject;
CREATE FUNCTION webos_identity.reserve_subject() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog AS $reservation$
BEGIN
    IF TG_OP='INSERT' THEN
        INSERT INTO webos_identity.subject(subject) VALUES(NEW.subject);
    ELSIF NEW.subject IS DISTINCT FROM OLD.subject THEN
        RAISE EXCEPTION 'Immutable account subject' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$reservation$;
REVOKE ALL ON FUNCTION webos_identity.reserve_subject() FROM PUBLIC;
CREATE TRIGGER reserve_subject BEFORE INSERT OR UPDATE OF subject ON webos_identity.account
    FOR EACH ROW EXECUTE FUNCTION webos_identity.reserve_subject();
COMMIT;
