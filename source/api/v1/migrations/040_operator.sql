ALTER TABLE rails_worker ADD COLUMN provider_errors integer NOT NULL DEFAULT 0;
CREATE FUNCTION rails_operator_action(operation text, target uuid, correlation uuid) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER AS $$
DECLARE result jsonb; owner_id uuid;
BEGIN
  IF (SELECT pg_has_role(session_user,oid,'member') FROM pg_roles WHERE rolname='rails_operator') IS DISTINCT FROM true THEN
    RAISE insufficient_privilege USING MESSAGE='Operator role required';
  END IF;
  IF correlation IS NULL OR (target IS NOT NULL) <> (operation IN ('suspend-user','restore-user','revoke-sessions','disable-identity')) THEN
    RAISE invalid_parameter_value USING MESSAGE='Invalid operation target';
  END IF;
  CASE operation
    WHEN 'status' THEN SELECT to_jsonb(s) INTO result FROM
      (SELECT c.paused,w.updated_at AS last_worker_tick,w.provider_errors FROM rails_controls c LEFT JOIN rails_worker w USING(singleton)) s;
    WHEN 'alerts' THEN SELECT coalesce(jsonb_agg(v),'[]'::jsonb) INTO result FROM
      (SELECT action,window_start,observations FROM rails_alerts ORDER BY id DESC LIMIT 100) v;
    WHEN 'audit' THEN SELECT coalesce(jsonb_agg(v),'[]'::jsonb) INTO result FROM
      (SELECT action,actor_id,resource_id,correlation_id,created_at FROM rails_audit ORDER BY id DESC LIMIT 100) v;
    WHEN 'review' THEN SELECT coalesce(jsonb_agg(v),'[]'::jsonb) INTO result FROM
      (SELECT id,status,updated_at FROM rails_payments WHERE status IN ('REQUIRES_REVIEW','REORG_DETECTED','RECONCILIATION_REQUIRED','FAILED') ORDER BY updated_at DESC LIMIT 100) v;
    WHEN 'pause','resume' THEN
      UPDATE rails_controls SET paused=(operation='pause') WHERE singleton;
      result=jsonb_build_object('paused',operation='pause');
    WHEN 'disable-identity' THEN
      SELECT user_id INTO STRICT owner_id FROM rails_identities WHERE id=target;
      PERFORM id FROM rails_users WHERE id=owner_id FOR UPDATE;
      UPDATE rails_identities SET status='disabled' WHERE id=target;
      UPDATE rails_users SET identity_version=identity_version+1,social_login_enabled=false WHERE id=owner_id;
      UPDATE rails_sessions SET revoked_at=now() WHERE user_id=owner_id AND revoked_at IS NULL;
      result=jsonb_build_object('disabled',target);
    WHEN 'suspend-user','restore-user','revoke-sessions' THEN
      SELECT id INTO STRICT owner_id FROM rails_users WHERE id=target AND status<>'deleted' FOR UPDATE;
      IF operation<>'revoke-sessions' THEN
        UPDATE rails_users SET status=CASE WHEN operation='suspend-user' THEN 'suspended' ELSE 'active' END WHERE id=target;
      END IF;
      IF operation<>'restore-user' THEN UPDATE rails_sessions SET revoked_at=now() WHERE user_id=target AND revoked_at IS NULL; END IF;
      result=jsonb_build_object('updated',target);
    ELSE RAISE invalid_parameter_value USING MESSAGE='Invalid operator operation';
  END CASE;
  INSERT INTO rails_audit(actor_id,action,resource_id,correlation_id)
    VALUES(NULL,'admin.'||operation,session_user||coalesce('/'||target::text,''),correlation::text);
  RETURN result;
END; $$;
-- Pin resolution even when a login has a writable temporary or personal schema.
DO $$ BEGIN EXECUTE format('ALTER FUNCTION %I.rails_operator_action(text,uuid,uuid) SET search_path TO pg_catalog,%I,pg_temp',
  current_schema(),current_schema()); END; $$;
REVOKE ALL ON FUNCTION rails_operator_action(text,uuid,uuid) FROM PUBLIC;
