CREATE TABLE rails_chatgpt_authorizations (
  id uuid PRIMARY KEY,
  client_id text NOT NULL,
  resource text NOT NULL,
  redirect_uri text NOT NULL,
  browser_digest text NOT NULL,
  oauth_state text NOT NULL,
  code_challenge text NOT NULL,
  request_expires_at timestamptz NOT NULL DEFAULT now()+interval '10 minutes',
  user_id uuid REFERENCES rails_users(id),
  session_id uuid REFERENCES rails_sessions(id) ON DELETE CASCADE,
  code_digest text UNIQUE,
  code_expires_at timestamptz,
  access_digest text UNIQUE,
  access_expires_at timestamptz,
  CHECK ((user_id IS NULL)=(session_id IS NULL)),
  CHECK (user_id IS NOT NULL OR (code_digest IS NULL AND access_digest IS NULL))
);
CREATE UNIQUE INDEX rails_chatgpt_user ON rails_chatgpt_authorizations(user_id) WHERE user_id IS NOT NULL;
CREATE INDEX rails_chatgpt_expiry ON rails_chatgpt_authorizations((COALESCE(access_expires_at,code_expires_at,request_expires_at)));
