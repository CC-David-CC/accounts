BEGIN;
-- Bootstrap an operator-approved offer at rollout before a Treasury login.
-- Later changes use the signed Treasury path. The deployment reference and
-- database operator distinguish the initial release from a person's signature.
ALTER TABLE webos_credit.intro_offer ALTER COLUMN authorized_by DROP NOT NULL;
ALTER TABLE webos_credit.intro_offer ADD COLUMN deployment_revision text,
    ADD COLUMN deployment_operator name,
    ADD CHECK ((authorized_by IS NOT NULL AND deployment_revision IS NULL AND deployment_operator IS NULL) OR
               (authorized_by IS NULL AND deployment_operator IS NOT NULL AND deployment_revision IS NOT NULL
                AND deployment_revision ~ '^([0-9a-f]{40}|[0-9a-f]{64})$'));
CREATE FUNCTION webos_credit.initialize_offer(reference uuid,periods integer,days integer,revision text) RETURNS uuid
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE current_id uuid; prior webos_credit.intro_offer%ROWTYPE;
BEGIN
    IF reference IS NULL OR periods IS NULL OR periods NOT BETWEEN 1 AND 51 OR days IS NULL OR days<1 OR revision IS NULL
        OR revision !~ '^([0-9a-f]{40}|[0-9a-f]{64})$' THEN
        RAISE EXCEPTION 'A release reference and valid signup terms are required.' USING ERRCODE='22023'; END IF;
    LOCK TABLE webos_credit.current_intro_offer IN SHARE ROW EXCLUSIVE MODE;
    SELECT offer INTO current_id FROM webos_credit.current_intro_offer WHERE singleton;
    IF current_id IS NOT NULL THEN
        SELECT * INTO STRICT prior FROM webos_credit.intro_offer WHERE id=current_id;
        IF (prior.id,prior.periods,prior.recovery_days,prior.deployment_revision) IS DISTINCT FROM (reference,periods,days,revision) THEN
            RAISE EXCEPTION 'An offer is already published. Use the signed Treasury controls to change it.' USING ERRCODE='P4801'; END IF;
        RETURN current_id;
    END IF;
    INSERT INTO webos_credit.intro_offer(id,periods,recovery_days,deployment_revision,deployment_operator)
        VALUES(reference,periods,days,revision,session_user);
    INSERT INTO webos_credit.current_intro_offer VALUES(true,reference);
    RETURN reference;
END $$;
REVOKE ALL ON FUNCTION webos_credit.initialize_offer(uuid,integer,integer,text) FROM PUBLIC;
COMMIT;
