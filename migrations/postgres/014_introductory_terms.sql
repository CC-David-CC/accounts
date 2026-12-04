BEGIN;
CREATE TABLE webos_credit.intro_offer (
    id uuid PRIMARY KEY, periods integer NOT NULL CHECK (periods BETWEEN 1 AND 51),
    recovery_days integer NOT NULL CHECK (recovery_days>0),
    authorized_by text NOT NULL REFERENCES webos_identity.subject,
    published_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE webos_credit.current_intro_offer (
    singleton boolean PRIMARY KEY CHECK(singleton), offer uuid NOT NULL REFERENCES webos_credit.intro_offer
);
CREATE TABLE webos_credit.signup_offer (
    subject text PRIMARY KEY REFERENCES webos_identity.subject, offer uuid NOT NULL REFERENCES webos_credit.intro_offer
);
CREATE TABLE webos_credit.recovery_window (
    subject text REFERENCES webos_identity.subject, due bigint, offer uuid NOT NULL REFERENCES webos_credit.intro_offer,
    expires bigint NOT NULL CHECK(expires>due), PRIMARY KEY (subject,due)
);
REVOKE ALL ON webos_credit.intro_offer,webos_credit.current_intro_offer,webos_credit.signup_offer,
    webos_credit.recovery_window FROM PUBLIC;

CREATE FUNCTION webos_credit.public_offer() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('id',o.id,'periods',o.periods,'periodHours',4,'renewalPrice',200,
      'welcome','10000','protected',((o.periods-1)*200)::text,'serviceAvailable',(10000-(o.periods-1)*200)::text,
      'recoveryDays',o.recovery_days)
    FROM webos_credit.current_intro_offer c JOIN webos_credit.intro_offer o ON o.id=c.offer
$$;

CREATE FUNCTION webos_credit.publish_offer(actor text,session_id uuid,idempotency uuid,previous uuid,
    total_periods integer,recover_days integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE current_id uuid; prior webos_credit.intro_offer%ROWTYPE;
BEGIN
    PERFORM FROM webos_identity.registered_session s JOIN webos_identity.account a USING(subject)
        JOIN webos_ledger.treasury t ON t.operator=a.subject
        WHERE s.sid=session_id AND a.subject=actor AND NOT a.disabled AND a.generation=s.account_generation
        AND s.deadline>floor(extract(epoch FROM clock_timestamp())) FOR SHARE OF s,a,t;
    IF NOT FOUND THEN RAISE EXCEPTION 'An active Treasury operator is required.' USING ERRCODE='P4801'; END IF;
    IF idempotency IS NULL OR total_periods IS NULL OR total_periods NOT BETWEEN 1 AND 51 OR recover_days IS NULL OR recover_days<1 THEN
        RAISE EXCEPTION 'Choose 1 to 51 four-hour periods and at least one recovery day.' USING ERRCODE='P4801';
    END IF;
    LOCK TABLE webos_credit.current_intro_offer IN SHARE ROW EXCLUSIVE MODE;
    SELECT offer INTO current_id FROM webos_credit.current_intro_offer WHERE singleton;
    SELECT * INTO prior FROM webos_credit.intro_offer WHERE id=idempotency;
    IF FOUND THEN
        IF (prior.authorized_by,prior.periods,prior.recovery_days) IS DISTINCT FROM (actor,total_periods,recover_days) THEN
            RAISE EXCEPTION 'This reference describes different signup terms.' USING ERRCODE='P4801';
        END IF;
        RETURN jsonb_build_object('id',prior.id,'periods',prior.periods,'recoveryDays',prior.recovery_days,'current',current_id=prior.id);
    END IF;
    IF current_id IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'The published offer changed. Refresh the Treasury statement.' USING ERRCODE='P4801';
    END IF;
    INSERT INTO webos_credit.intro_offer(id,periods,recovery_days,authorized_by) VALUES(idempotency,total_periods,recover_days,actor);
    INSERT INTO webos_credit.current_intro_offer VALUES(true,idempotency)
        ON CONFLICT(singleton) DO UPDATE SET offer=excluded.offer;
    RETURN jsonb_build_object('id',idempotency,'periods',total_periods,'recoveryDays',recover_days,'current',true);
END $$;

CREATE OR REPLACE FUNCTION webos_credit.new_account() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE offered uuid; quoted text:=nullif(current_setting('webos_credit.quoted_offer',true),'');
BEGIN
    IF EXISTS(TABLE webos_credit.renewal_policy) THEN
        SELECT offer INTO offered FROM webos_credit.current_intro_offer WHERE singleton FOR SHARE;
        IF offered::text IS DISTINCT FROM quoted THEN
            RAISE EXCEPTION 'The signup terms changed. Refresh to review them.' USING ERRCODE='WC412';
        END IF;
        INSERT INTO webos_credit.account_lifetime(subject,paid_through,signup_pending) VALUES(NEW.subject,NEW.created+14400,true);
        IF offered IS NOT NULL THEN INSERT INTO webos_credit.signup_offer VALUES(NEW.subject,offered); END IF;
    ELSIF quoted IS NOT NULL THEN
        RAISE EXCEPTION 'The signup terms changed. Refresh to review them.' USING ERRCODE='WC412';
    END IF;
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION webos_credit.finish_signup(actor text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE life webos_credit.account_lifetime%ROWTYPE; count_periods integer;
BEGIN
    SELECT * INTO STRICT life FROM webos_credit.account_lifetime WHERE subject=actor FOR UPDATE;
    IF life.signup_pending THEN
        SELECT o.periods INTO count_periods FROM webos_credit.signup_offer s JOIN webos_credit.intro_offer o ON o.id=s.offer
            WHERE s.subject=actor;
        IF FOUND THEN PERFORM webos_ledger.protect_signup(actor,life.paid_through,count_periods);
        ELSE PERFORM webos_ledger.signup_credit(actor); END IF;
        UPDATE webos_credit.account_lifetime SET signup_pending=false WHERE subject=actor;
    END IF;
END $$;

CREATE FUNCTION webos_credit.intro_state(actor text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_strip_nulls(jsonb_build_object('periods',o.periods,'protected',coalesce(r.protected,0)::text,
        'remaining',r.remaining,'guaranteedUntil',r.first_due+14400*r.additional_periods,
        'recoveryDays',coalesce(o.recovery_days,current_policy.recovery_days),'recoveryDeadline',w.expires))
    FROM webos_credit.account_lifetime l
    LEFT JOIN webos_credit.signup_offer s USING(subject)
    LEFT JOIN webos_credit.intro_offer o ON o.id=s.offer
    LEFT JOIN webos_ledger.renewal_reserve r USING(subject)
    LEFT JOIN webos_credit.recovery_window w ON w.subject=l.subject AND w.due=l.paid_through
    LEFT JOIN (SELECT o.recovery_days FROM webos_credit.current_intro_offer c
                 JOIN webos_credit.intro_offer o ON o.id=c.offer) current_policy ON true
    WHERE l.subject=actor
$$;

CREATE OR REPLACE FUNCTION webos_credit.process_due(actor text, expected_due bigint) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE life webos_credit.account_lifetime%ROWTYPE; offer webos_credit.intro_offer%ROWTYPE;
    result jsonb; now_s bigint; deadline bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    IF NOT EXISTS(SELECT FROM webos_management.am_retained r JOIN webos_management.am_membership m USING(subject)
        JOIN webos_identity.account a USING(subject) WHERE m.role='administrator' AND NOT a.disabled) THEN
        RAISE EXCEPTION 'An active retained administrator is required.' USING ERRCODE='P4801';
    END IF;
    PERFORM FROM webos_identity.account WHERE subject=actor FOR UPDATE;
    SELECT * INTO life FROM webos_credit.account_lifetime WHERE subject=actor FOR UPDATE;
    now_s=floor(extract(epoch FROM clock_timestamp()));
    IF NOT FOUND OR NOT EXISTS(TABLE webos_credit.renewal_policy) OR life.paid_through IS DISTINCT FROM expected_due
       OR life.paid_through>now_s OR EXISTS(SELECT FROM webos_management.am_retained WHERE subject=actor)
       OR EXISTS(SELECT FROM webos_management.am_retiring WHERE subject=actor) THEN RETURN 'skipped'; END IF;
    PERFORM webos_credit.finish_signup(actor);
    SELECT o.* INTO offer FROM webos_credit.intro_offer o WHERE o.id=coalesce(
        (SELECT s.offer FROM webos_credit.signup_offer s WHERE s.subject=actor),
        (SELECT c.offer FROM webos_credit.current_intro_offer c WHERE c.singleton));
    IF offer.id IS NOT NULL THEN
        BEGIN
            result=webos_ledger.pay_renewal(actor,expected_due);
        EXCEPTION WHEN SQLSTATE 'P4803' THEN
            INSERT INTO webos_credit.recovery_window(subject,due,offer,expires)
                VALUES(actor,expected_due,offer.id,greatest(expected_due,floor(extract(epoch FROM offer.published_at))::bigint)
                    +86400::bigint*offer.recovery_days) ON CONFLICT DO NOTHING;
            SELECT w.expires INTO deadline FROM webos_credit.recovery_window w WHERE w.subject=actor AND w.due=expected_due;
            IF now_s<deadline THEN RETURN 'recovering'; END IF;
        END;
    END IF;
    IF result IS NULL THEN
        BEGIN
            result=webos_ledger.renew_or_retire(actor,expected_due);
        EXCEPTION WHEN SQLSTATE 'P4805' THEN
            UPDATE webos_credit.account_lifetime SET decision_at=coalesce(decision_at,now_s) WHERE subject=actor;
            RETURN 'deferred';
        END;
    END IF;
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
    UPDATE webos_credit.account_lifetime SET paid_through=greatest(coalesce(life.decision_at,now_s),
        (result->>'finishedAt')::bigint)+14400, decision_at=NULL WHERE subject=actor;
    RETURN 'renewed';
END $$;
CREATE FUNCTION webos_credit.resume_account(actor text,session_id uuid,expected_due bigint,accepted_cc integer)
RETURNS jsonb LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE now_s bigint; result jsonb; expires bigint; paid bigint;
BEGIN
    PERFORM pg_advisory_xact_lock(4820,0);
    now_s=floor(extract(epoch FROM clock_timestamp()));
    PERFORM FROM webos_identity.registered_session s JOIN webos_identity.account a USING(subject)
      WHERE s.sid=session_id AND a.subject=actor AND NOT a.disabled AND s.account_generation=a.generation
          AND s.deadline>now_s FOR SHARE OF s,a;
    IF NOT FOUND THEN RAISE EXCEPTION 'Sign in to resume your account.' USING ERRCODE='P4801'; END IF;
    IF accepted_cc IS DISTINCT FROM 200 OR expected_due IS NULL THEN
        RAISE EXCEPTION 'Review the 200 CC renewal for this period.' USING ERRCODE='P4801';
    END IF;
    SELECT l.paid_through INTO paid FROM webos_credit.account_lifetime l WHERE l.subject=actor FOR UPDATE;
    SELECT w.expires INTO expires FROM webos_credit.recovery_window w WHERE w.subject=actor AND w.due=expected_due;
    IF NOT FOUND THEN RAISE EXCEPTION 'No recovery renewal is due for this period.' USING ERRCODE='P4801'; END IF;
    IF paid>expected_due THEN
        SELECT webos_ledger.receipt(o) INTO result FROM webos_ledger.operations o
          WHERE o.reference='renewal:'||actor||':'||expected_due AND o.subject=actor AND o.kind='hold' AND o.status='posted';
        IF FOUND THEN RETURN result; END IF;
    END IF;
    IF expires<=now_s OR paid IS DISTINCT FROM expected_due OR paid>now_s THEN
        RAISE EXCEPTION 'This recovery period is unavailable.' USING ERRCODE='P4801';
    END IF;
    -- Insufficient funds leaves the live recovery window intact. A successful
    -- timer or browser retry reads the same actor-and-period receipt.
    result=webos_ledger.pay_renewal(actor,expected_due);
    IF webos_credit.process_due(actor,expected_due)<>'renewed' THEN
        RAISE EXCEPTION 'Refresh the statement and check the renewal.' USING ERRCODE='P4801';
    END IF;
    RETURN result;
END $$;
REVOKE ALL ON FUNCTION webos_credit.public_offer(),webos_credit.intro_state(text),
    webos_credit.publish_offer(text,uuid,uuid,uuid,integer,integer),webos_credit.resume_account(text,uuid,bigint,integer) FROM PUBLIC;
COMMIT;
