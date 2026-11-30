BEGIN;
CREATE FUNCTION webos_management.change_role(target_subject text, role_name text, grant_role boolean)
RETURNS void LANGUAGE plpgsql SET search_path=pg_catalog AS $role$
BEGIN
    IF grant_role IS NULL OR role_name IS NULL OR role_name NOT IN ('administrator','moderator') THEN
        RAISE EXCEPTION 'Invalid role operation';
    END IF;
    PERFORM pg_advisory_xact_lock(4820,0);
    PERFORM FROM webos_identity.account WHERE subject=target_subject AND NOT disabled FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'Select an active account'; END IF;
    IF EXISTS (SELECT FROM webos_management.am_retiring WHERE subject=target_subject) THEN
        RAISE EXCEPTION 'Account cleanup is in progress';
    END IF;
    IF grant_role THEN
        INSERT INTO webos_management.am_membership VALUES(target_subject,role_name) ON CONFLICT DO NOTHING;
        INSERT INTO webos_management.am_retained VALUES(target_subject) ON CONFLICT DO NOTHING;
    ELSE
        IF role_name='administrator' AND NOT EXISTS (
            SELECT FROM webos_management.am_membership m JOIN webos_identity.account a USING(subject)
            WHERE m.role='administrator' AND a.subject<>target_subject AND NOT a.disabled
        ) THEN RAISE EXCEPTION 'Assign another active administrator first'; END IF;
        DELETE FROM webos_management.am_membership WHERE subject=target_subject AND role=role_name;
    END IF;
    INSERT INTO webos_management.am_audit(at,actor,target,operation,outcome)
        VALUES(extract(epoch from clock_timestamp())::bigint,'operator',target_subject,
               (CASE WHEN grant_role THEN 'grant ' ELSE 'revoke ' END)||role_name,'ok');
END;
$role$;
REVOKE ALL ON FUNCTION webos_management.change_role(text,text,boolean) FROM PUBLIC;
COMMIT;
