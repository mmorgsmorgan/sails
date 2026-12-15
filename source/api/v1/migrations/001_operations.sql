CREATE TABLE rails_controls (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  paused boolean NOT NULL DEFAULT false
);
INSERT INTO rails_controls DEFAULT VALUES;
CREATE TABLE rails_audit (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id uuid, action text NOT NULL, resource_id text, correlation_id text,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX rails_audit_actor ON rails_audit(actor_id,created_at DESC);
CREATE INDEX rails_audit_action ON rails_audit(action,created_at DESC);
CREATE FUNCTION rails_protect_audit() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'audit records are append-only'; END;
$$;
CREATE TRIGGER rails_audit_append_only BEFORE UPDATE OR DELETE OR TRUNCATE ON rails_audit
  FOR EACH STATEMENT EXECUTE FUNCTION rails_protect_audit();
CREATE TABLE rails_rate_windows (key text PRIMARY KEY, started_at timestamptz NOT NULL, hits integer NOT NULL CHECK(hits>0));
