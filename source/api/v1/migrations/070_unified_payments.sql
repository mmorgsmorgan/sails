ALTER TABLE rails_users ADD COLUMN username text UNIQUE
  CHECK (username ~ '^[a-z][a-z0-9_]{2,23}$');

ALTER TABLE rails_social_starts
  ALTER COLUMN target_id DROP NOT NULL,
  ALTER COLUMN target_discord_id DROP NOT NULL,
  ADD CHECK ((target_id IS NOT NULL AND target_discord_id IS NOT NULL)
    OR (kind='send' AND target_id IS NULL AND target_discord_id IS NULL));

ALTER TABLE rails_payments
  ALTER COLUMN recipient_id DROP NOT NULL,
  ALTER COLUMN sender_identity_id DROP NOT NULL,
  ALTER COLUMN recipient_identity_id DROP NOT NULL,
  ALTER COLUMN sender_discord_id DROP NOT NULL,
  ALTER COLUMN recipient_discord_id DROP NOT NULL,
  ALTER COLUMN recipient_destination_id DROP NOT NULL,
  ADD COLUMN sender_username text,
  ADD COLUMN recipient_username text,
  ADD COLUMN recipient_kind text NOT NULL DEFAULT 'discord',
  ADD COLUMN source_origin text NOT NULL DEFAULT 'web' CHECK (source_origin IN ('web','discord','chatgpt')),
  ADD CHECK (
    (recipient_kind='wallet' AND recipient_id IS NULL AND recipient_destination_id IS NULL AND recipient_username IS NULL
      AND recipient_identity_id IS NULL AND recipient_discord_id IS NULL
      AND ((source_origin='discord' AND sender_identity_id IS NOT NULL AND sender_discord_id IS NOT NULL)
        OR (source_origin<>'discord' AND sender_identity_id IS NULL AND sender_discord_id IS NULL)))
    OR (recipient_kind='username' AND recipient_id IS NOT NULL AND recipient_destination_id IS NOT NULL AND recipient_username IS NOT NULL
      AND sender_identity_id IS NULL AND recipient_identity_id IS NULL AND sender_discord_id IS NULL AND recipient_discord_id IS NULL)
    OR (recipient_kind='discord' AND recipient_id IS NOT NULL AND recipient_destination_id IS NOT NULL
      AND sender_identity_id IS NOT NULL AND recipient_identity_id IS NOT NULL AND sender_discord_id IS NOT NULL AND recipient_discord_id IS NOT NULL)
  );

ALTER TABLE rails_payment_requests
  ALTER COLUMN requester_discord_id DROP NOT NULL,
  ALTER COLUMN target_discord_id DROP NOT NULL,
  ADD COLUMN requester_username text,
  ADD COLUMN target_username text,
  ADD COLUMN recipient_kind text NOT NULL DEFAULT 'discord',
  ADD COLUMN source_origin text NOT NULL DEFAULT 'web' CHECK (source_origin IN ('web','discord','chatgpt')),
  ADD CHECK (
    (recipient_kind='username' AND requester_discord_id IS NULL AND target_discord_id IS NULL
      AND requester_username IS NOT NULL AND target_username IS NOT NULL)
    OR (recipient_kind='discord' AND requester_discord_id IS NOT NULL AND target_discord_id IS NOT NULL)
  );

UPDATE rails_payments p SET source_origin='discord'
  WHERE p.source_start_id IS NOT NULL OR EXISTS (
    SELECT 1 FROM rails_payment_requests r WHERE r.id=p.payment_request_id AND r.source_start_id IS NOT NULL
  );
UPDATE rails_payment_requests SET source_origin='discord' WHERE source_start_id IS NOT NULL;

CREATE FUNCTION rails_preserve_transfer_origin() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'The payment source and recipient selector are immutable';
END; $$;

CREATE TRIGGER rails_payment_origin_guard BEFORE UPDATE ON rails_payments FOR EACH ROW
  WHEN (ROW(OLD.source_origin,OLD.recipient_kind,OLD.sender_username,OLD.recipient_username) IS DISTINCT FROM
        ROW(NEW.source_origin,NEW.recipient_kind,NEW.sender_username,NEW.recipient_username))
  EXECUTE FUNCTION rails_preserve_transfer_origin();
CREATE TRIGGER rails_request_origin_guard BEFORE UPDATE ON rails_payment_requests FOR EACH ROW
  WHEN (ROW(OLD.source_origin,OLD.recipient_kind,OLD.requester_username,OLD.target_username) IS DISTINCT FROM
        ROW(NEW.source_origin,NEW.recipient_kind,NEW.requester_username,NEW.target_username))
  EXECUTE FUNCTION rails_preserve_transfer_origin();
