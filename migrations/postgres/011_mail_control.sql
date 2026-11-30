BEGIN;
CREATE SCHEMA webos_mail;

-- The mail worker needs a public name and registration order, never a password
-- hash or a session token. The mail policy facts are owned by Account Management.
CREATE VIEW webos_mail.accounts AS
    SELECT subject,username,created FROM webos_identity.account;
CREATE VIEW webos_mail.account_policy AS
    SELECT subject,disabled FROM webos_identity.account;

-- Mail removal can finish independently of Chat and Files retirement.
CREATE TABLE webos_mail.retirement (
    subject text PRIMARY KEY REFERENCES webos_identity.subject
);
ALTER TABLE webos_mail.retirement ENABLE ROW LEVEL SECURITY;
CREATE FUNCTION webos_mail.pending_retirements()
RETURNS TABLE(subject text, account_id text, creating boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT r.subject,b.account_id,c.subject IS NOT NULL FROM webos_management.am_retiring r
      JOIN webos_identity.account a USING(subject)
      LEFT JOIN webos_management.am_mail_binding b USING(subject)
      LEFT JOIN webos_management.am_mail_creating c USING(subject)
      WHERE a.disabled AND NOT EXISTS(SELECT FROM webos_mail.retirement m WHERE m.subject=r.subject)
      ORDER BY r.subject
$$;
CREATE FUNCTION webos_mail.finish_retirement(actor text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    IF EXISTS(SELECT FROM webos_mail.retirement WHERE subject=actor) THEN RETURN; END IF;
    PERFORM FROM webos_management.am_retiring r JOIN webos_identity.account a USING(subject)
      WHERE r.subject=actor AND a.disabled FOR UPDATE OF r,a;
    IF NOT FOUND THEN RAISE EXCEPTION 'Mail retirement requires a disabled retiring account' USING ERRCODE='42501'; END IF;
    DELETE FROM webos_management.am_mail_creating WHERE subject=actor;
    DELETE FROM webos_management.am_mail_binding WHERE subject=actor;
    INSERT INTO webos_mail.retirement VALUES(actor);
END $$;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA webos_mail FROM PUBLIC;
REVOKE ALL ON SCHEMA webos_mail FROM PUBLIC;
COMMIT;
