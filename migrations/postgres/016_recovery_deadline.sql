BEGIN;
-- Positive incoming payments can fund an existing recovery until its deadline.
-- Successful retries and reversals keep their original settlement terms.
CREATE FUNCTION webos_credit.recovery_status(who text) RETURNS text
LANGUAGE sql VOLATILE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT CASE WHEN floor(extract(epoch FROM clock_timestamp()))<w.expires THEN 'recovering' ELSE 'expired' END
    FROM webos_credit.account_lifetime l JOIN webos_credit.recovery_window w ON (w.subject,w.due)=(l.subject,l.paid_through)
    WHERE l.subject=who AND NOT EXISTS(SELECT FROM webos_management.am_retained r WHERE r.subject=who)
$$;
CREATE FUNCTION webos_credit.require_fundable_beneficiary() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE beneficiary text;
BEGIN
    IF NEW.destination<>'treasury' AND EXISTS (SELECT FROM webos_ledger.operations o
        WHERE o.seq=NEW.operation AND o.kind IN ('grant','transfer')) THEN
        SELECT w.subject INTO beneficiary FROM webos_ledger.wallet w WHERE w.id=NEW.destination;
        IF webos_credit.recovery_status(beneficiary)='expired' THEN
            RAISE EXCEPTION 'The beneficiary’s recovery period has ended.' USING ERRCODE='P4801';
        END IF;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER require_fundable_beneficiary BEFORE INSERT ON webos_ledger.movements FOR EACH ROW
    EXECUTE FUNCTION webos_credit.require_fundable_beneficiary();
REVOKE ALL ON FUNCTION webos_credit.recovery_status(text),webos_credit.require_fundable_beneficiary() FROM PUBLIC;
COMMIT;
