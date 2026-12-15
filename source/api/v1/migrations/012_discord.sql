CREATE TABLE rails_discord_interactions (
  interaction_id text PRIMARY KEY, kind text NOT NULL, actor_discord_id text NOT NULL,
  expires_at timestamptz NOT NULL DEFAULT (now()+interval '1 day')
);
CREATE INDEX rails_discord_interactions_expiry ON rails_discord_interactions(expires_at);
CREATE TABLE rails_social_starts (
  id uuid PRIMARY KEY, kind text NOT NULL CHECK(kind IN ('send','request')),
  actor_id uuid NOT NULL REFERENCES rails_users(id), target_id uuid NOT NULL REFERENCES rails_users(id),
  actor_discord_id text NOT NULL, target_discord_id text NOT NULL,
  interaction_id text NOT NULL UNIQUE, expires_at timestamptz NOT NULL DEFAULT (now()+interval '10 minutes'),
  CHECK(actor_id <> target_id)
);
CREATE TABLE rails_bot_installations (
  guild_id text PRIMARY KEY, last_seen_at timestamptz NOT NULL DEFAULT now()
);
