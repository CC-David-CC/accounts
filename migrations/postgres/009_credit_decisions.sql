BEGIN;
-- The gateway can acknowledge only an outstanding signup created by the
-- registered-account trigger. Pending legacy deliveries reuse the exact receipt.
CREATE FUNCTION webos_credit.finish_signup(actor text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE pending boolean;
BEGIN
    SELECT signup_pending INTO STRICT pending FROM webos_credit.account_lifetime
        WHERE subject=actor FOR UPDATE;
    IF pending THEN
        PERFORM webos_ledger.signup_credit(actor);
        UPDATE webos_credit.account_lifetime SET signup_pending=false WHERE subject=actor;
    END IF;
END $$;

CREATE FUNCTION webos_credit.timing(actor text) RETURNS TABLE(paid_through bigint,retained boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT l.paid_through,EXISTS(SELECT FROM webos_management.am_retained r WHERE r.subject=actor)
    FROM webos_credit.account_lifetime l WHERE l.subject=actor
$$;

CREATE FUNCTION webos_credit.ready() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT EXISTS(TABLE webos_credit.renewal_policy) AND EXISTS(SELECT FROM webos_ledger.bound_authority())
      AND NOT EXISTS(SELECT FROM webos_identity.account a LEFT JOIN webos_credit.account_lifetime l USING(subject)
                     WHERE l.subject IS NULL)
$$;

CREATE FUNCTION webos_credit.pending_cleanup() RETURNS bigint
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT count(*) FROM webos_management.am_retiring
$$;

CREATE FUNCTION webos_credit.due_accounts() RETURNS TABLE(subject text, paid_through bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT l.subject,l.paid_through FROM webos_credit.account_lifetime l
    WHERE l.paid_through<=floor(extract(epoch FROM statement_timestamp()))
      AND NOT EXISTS(SELECT FROM webos_management.am_retained r WHERE r.subject=l.subject)
      AND NOT EXISTS(SELECT FROM webos_management.am_retiring r WHERE r.subject=l.subject)
    ORDER BY l.paid_through,l.subject
$$;

CREATE FUNCTION webos_credit.process_due(actor text, expected_due bigint) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
    life webos_credit.account_lifetime%ROWTYPE;
    result jsonb;
    now_s bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    IF NOT EXISTS(SELECT FROM webos_management.am_retained r JOIN webos_management.am_membership m USING(subject)
                  JOIN webos_identity.account a USING(subject) WHERE m.role='administrator' AND NOT a.disabled) THEN
        RAISE EXCEPTION 'An active retained administrator is required.' USING ERRCODE='P4801';
    END IF;
    PERFORM FROM webos_identity.account WHERE subject=actor FOR UPDATE;
    SELECT * INTO life FROM webos_credit.account_lifetime WHERE subject=actor FOR UPDATE;
    now_s := floor(extract(epoch FROM clock_timestamp()));
    IF NOT FOUND OR NOT EXISTS(TABLE webos_credit.renewal_policy) OR life.paid_through IS DISTINCT FROM expected_due
      OR life.paid_through>now_s OR EXISTS(SELECT FROM webos_management.am_retained WHERE subject=actor)
      OR EXISTS(SELECT FROM webos_management.am_retiring WHERE subject=actor) THEN
        RETURN 'skipped';
    END IF;
    PERFORM webos_credit.finish_signup(actor);
    BEGIN
        result := webos_ledger.renew_or_retire(actor,life.paid_through);
    EXCEPTION WHEN SQLSTATE 'P4805' THEN
        UPDATE webos_credit.account_lifetime SET decision_at=coalesce(decision_at,now_s) WHERE subject=actor;
        RETURN 'deferred';
    END;
    IF result->>'kind'='retire' THEN
        INSERT INTO webos_management.am_retiring(subject) VALUES(actor);
        UPDATE webos_identity.account SET generation=generation+1,disabled=true WHERE subject=actor;
        DELETE FROM webos_identity.registered_session WHERE subject=actor;
        DELETE FROM webos_management.am_reset_code WHERE subject=actor;
        UPDATE webos_credit.account_lifetime SET decision_at=NULL WHERE subject=actor;
        RETURN 'retiring';
    END IF;
    IF result->>'kind' IS DISTINCT FROM 'hold' OR result->>'status' IS DISTINCT FROM 'posted' THEN
        RAISE EXCEPTION 'Unconfirmed renewal outcome.' USING ERRCODE='P4801';
    END IF;
    UPDATE webos_credit.account_lifetime SET
        paid_through=greatest(coalesce(life.decision_at,now_s),(result->>'finishedAt')::bigint)+14400,
        decision_at=NULL WHERE subject=actor;
    RETURN 'renewed';
END $$;
REVOKE ALL ON FUNCTION webos_credit.finish_signup(text),webos_credit.timing(text),webos_credit.ready(),
    webos_credit.due_accounts(),webos_credit.pending_cleanup(),webos_credit.process_due(text,bigint) FROM PUBLIC;
COMMIT;
