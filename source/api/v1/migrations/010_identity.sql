CREATE TABLE rails_users (
  id uuid PRIMARY KEY,
  email text UNIQUE CHECK (email = lower(email)),
  display_name text NOT NULL DEFAULT '',
  password_hash text,
  recovery_digest text,
  social_login_enabled boolean NOT NULL DEFAULT true,
  identity_version bigint NOT NULL DEFAULT 0,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','deleted')),
  auth_window timestamptz NOT NULL DEFAULT now(),
  auth_attempts integer NOT NULL DEFAULT 0,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (status = 'deleted' OR (email IS NOT NULL AND password_hash IS NOT NULL AND recovery_digest IS NOT NULL))
);

CREATE TABLE rails_sessions (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES rails_users(id),
  token_digest text NOT NULL UNIQUE,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz
);
CREATE INDEX rails_sessions_owner ON rails_sessions(user_id, created_at DESC);

CREATE TABLE rails_identities (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES rails_users(id),
  platform text NOT NULL,
  external_user_id text,
  username text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  verified_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (platform, external_user_id),
  CHECK (status = 'disabled' OR external_user_id IS NOT NULL)
);
CREATE UNIQUE INDEX rails_identities_owner_platform ON rails_identities(user_id,platform)
  WHERE external_user_id IS NOT NULL;

CREATE TABLE rails_destinations (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES rails_users(id),
  address text NOT NULL CHECK (address ~ '^0x[0-9a-f]{40}$' AND address <> '0x0000000000000000000000000000000000000000'),
  network text NOT NULL DEFAULT 'arc-testnet' CHECK (network = 'arc-testnet'),
  is_default boolean NOT NULL DEFAULT true,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  verified_at timestamptz NOT NULL DEFAULT now(),
  CHECK (status = 'active' OR NOT is_default)
);
CREATE UNIQUE INDEX rails_destinations_default ON rails_destinations(user_id) WHERE is_default;
CREATE UNIQUE INDEX rails_destinations_address ON rails_destinations(network,address) WHERE status = 'active';
CREATE INDEX rails_destinations_owner ON rails_destinations(user_id);

CREATE TABLE rails_link_grants (
  token_digest text PRIMARY KEY,
  discord_user_id text NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX rails_link_grants_expiry ON rails_link_grants(expires_at);

CREATE TABLE rails_oauth_states (
  state_digest text PRIMARY KEY,
  verifier_digest text NOT NULL,
  purpose text NOT NULL CHECK (purpose IN ('link','login')),
  session_id uuid REFERENCES rails_sessions(id),
  user_id uuid REFERENCES rails_users(id),
  expected_external_id text,
  link_version bigint,
  expires_at timestamptz NOT NULL,
  CHECK ((purpose = 'link' AND user_id IS NOT NULL AND session_id IS NOT NULL AND link_version IS NOT NULL)
    OR (purpose = 'login' AND user_id IS NULL AND session_id IS NULL AND expected_external_id IS NULL AND link_version IS NULL))
);
CREATE INDEX rails_oauth_states_expiry ON rails_oauth_states(expires_at);

CREATE TABLE rails_wallet_challenges (
  id uuid PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES rails_users(id),
  session_id uuid NOT NULL REFERENCES rails_sessions(id),
  address text NOT NULL,
  message text NOT NULL,
  expires_at timestamptz NOT NULL,
  UNIQUE (user_id)
);
CREATE INDEX rails_wallet_challenges_expiry ON rails_wallet_challenges(expires_at);
