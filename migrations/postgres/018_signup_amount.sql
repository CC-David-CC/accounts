-- Requires Ledger 012. This migration does not publish an offer or move funds.
BEGIN;
SET LOCAL lock_timeout='4s';
LOCK TABLE webos_credit.current_intro_offer IN SHARE ROW EXCLUSIVE MODE;
ALTER TABLE webos_credit.intro_offer ADD COLUMN welcome bigint NOT NULL DEFAULT 10000
    CHECK (welcome IN (10000,100000));

CREATE OR REPLACE FUNCTION webos_credit.public_offer() RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path=pg_catalog AS $$
    SELECT jsonb_build_object('id',o.id,'periods',o.periods,'periodHours',4,'renewalPrice',200,
      'welcome',o.welcome::text,'nextWelcome','100000','protected',((o.periods-1)*200)::text,'serviceAvailable',(o.welcome-(o.periods-1)*200)::text,
      'recoveryDays',o.recovery_days)
    FROM webos_credit.current_intro_offer c JOIN webos_credit.intro_offer o ON o.id=c.offer
$$;

CREATE OR REPLACE FUNCTION webos_credit.publish_offer(actor text,session_id uuid,idempotency uuid,previous uuid,
    total_periods integer,recover_days integer) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE current_id uuid; prior webos_credit.intro_offer%ROWTYPE;
    reviewed text:=coalesce(nullif(current_setting('webos_credit.reviewed_welcome',true),''),'10000');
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
        IF (prior.authorized_by,prior.periods,prior.recovery_days,prior.welcome::text)
           IS DISTINCT FROM (actor,total_periods,recover_days,reviewed) THEN
            RAISE EXCEPTION 'This reference describes different signup terms.' USING ERRCODE='P4801';
        END IF;
        RETURN jsonb_build_object('id',prior.id,'periods',prior.periods,'recoveryDays',prior.recovery_days,'current',current_id=prior.id);
    END IF;
    IF current_id IS DISTINCT FROM previous THEN
        RAISE EXCEPTION 'The published offer changed. Refresh the Treasury statement.' USING ERRCODE='P4801';
    END IF;
    -- The first publication on an unconfigured installation stays at the
    -- legacy amount. Only a reviewed replacement can raise the grant.
    IF reviewed IS DISTINCT FROM (CASE WHEN current_id IS NULL THEN '10000' ELSE '100000' END) THEN
        RAISE EXCEPTION 'The signup grant changed. Refresh and review the terms.' USING ERRCODE='P4801';
    END IF;
    INSERT INTO webos_credit.intro_offer(id,periods,recovery_days,authorized_by,welcome)
        VALUES(idempotency,total_periods,recover_days,actor,reviewed::bigint);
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
        IF offered IS NOT NULL THEN
            INSERT INTO webos_credit.signup_offer VALUES(NEW.subject,offered);
            INSERT INTO webos_ledger.signup_entitlement(subject,amount)
                VALUES(NEW.subject,(SELECT welcome FROM webos_credit.intro_offer WHERE id=offered));
        END IF;
    ELSIF quoted IS NOT NULL THEN
        RAISE EXCEPTION 'The signup terms changed. Refresh to review them.' USING ERRCODE='WC412';
    END IF;
    RETURN NEW;
END $$;
COMMIT;
