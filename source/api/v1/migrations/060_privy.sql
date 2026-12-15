ALTER TABLE rails_users ADD COLUMN privy_did text UNIQUE, ADD COLUMN embedded_address text;
ALTER TABLE rails_users DROP CONSTRAINT rails_users_check;
ALTER TABLE rails_users ADD CHECK (status='deleted' OR privy_did IS NOT NULL OR
  (email IS NOT NULL AND password_hash IS NOT NULL AND recovery_digest IS NOT NULL));
ALTER TABLE rails_sessions ADD COLUMN privy_sid text UNIQUE;
ALTER TABLE rails_identities ADD COLUMN source text NOT NULL DEFAULT 'rails' CHECK(source IN ('rails','privy','github-gist'));
ALTER TABLE rails_sessions ADD COLUMN github_challenge text, ADD COLUMN github_expires timestamptz;
