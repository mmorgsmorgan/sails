-- Audit is part of the same transaction as every operator action. This also
-- protects the admin event namespace from ordinary runtime INSERT privileges.
CREATE FUNCTION rails_check_operator_audit() RETURNS trigger
LANGUAGE plpgsql SET search_path TO pg_catalog,pg_temp AS $$
DECLARE connected_at timestamptz;
BEGIN
  IF NEW.action NOT LIKE 'admin.%' THEN RETURN NEW; END IF;
  IF (SELECT pg_has_role(session_user,oid,'member') FROM pg_roles WHERE rolname='rails_operator') IS DISTINCT FROM true
     OR NEW.actor_id IS NOT NULL OR NEW.resource_id IS NULL OR split_part(NEW.resource_id,'/',1) <> session_user THEN
    RAISE insufficient_privilege USING MESSAGE='Named operator session required';
  END IF;
  IF NEW.action NOT IN ('admin.status','admin.alerts','admin.audit','admin.review') THEN
    SELECT backend_start INTO connected_at FROM pg_stat_activity WHERE pid=pg_backend_pid();
    IF connected_at IS NULL OR connected_at < clock_timestamp()-interval '2 minutes' THEN
      RAISE insufficient_privilege USING MESSAGE='Reconnect with fresh operator credentials';
    END IF;
  END IF;
  RETURN NEW;
END; $$;
CREATE TRIGGER rails_operator_audit_proof BEFORE INSERT ON rails_audit
  FOR EACH ROW WHEN (NEW.action LIKE 'admin.%') EXECUTE FUNCTION rails_check_operator_audit();
