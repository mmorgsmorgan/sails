CREATE TABLE rails_payment_requests (
  id uuid PRIMARY KEY,
  requester_id uuid NOT NULL REFERENCES rails_users(id),
  target_id uuid NOT NULL REFERENCES rails_users(id),
  requester_discord_id text NOT NULL,
  target_discord_id text NOT NULL,
  provider text NOT NULL CHECK (provider IN ('mock','arc-testnet')),
  amount_atomic bigint NOT NULL CHECK (amount_atomic BETWEEN 1 AND 100000000),
  status text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','ACCEPTED','DECLINED','EXPIRED')),
  source_start_id uuid UNIQUE,
  idempotency_key uuid NOT NULL,
  request_fingerprint text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '1 day',
  CHECK (requester_id <> target_id),
  UNIQUE (requester_id,idempotency_key)
);
CREATE INDEX rails_requests_received ON rails_payment_requests(target_id,created_at DESC);
CREATE INDEX rails_requests_sent ON rails_payment_requests(requester_id,created_at DESC);

-- An intent and its one transaction share a row. Only verified references are
-- globally unique. Unverified client reports cannot reserve somebody else's hash.
CREATE TABLE rails_payments (
  id uuid PRIMARY KEY,
  sender_id uuid NOT NULL REFERENCES rails_users(id),
  recipient_id uuid NOT NULL REFERENCES rails_users(id),
  sender_identity_id uuid NOT NULL REFERENCES rails_identities(id),
  recipient_identity_id uuid NOT NULL REFERENCES rails_identities(id),
  sender_discord_id text NOT NULL,
  recipient_discord_id text NOT NULL,
  sender_destination_id uuid NOT NULL REFERENCES rails_destinations(id),
  recipient_destination_id uuid NOT NULL REFERENCES rails_destinations(id),
  sender_address text NOT NULL CHECK (sender_address ~ '^0x[0-9a-f]{40}$'),
  recipient_address text NOT NULL CHECK (recipient_address ~ '^0x[0-9a-f]{40}$'),
  provider text NOT NULL CHECK (provider IN ('mock','arc-testnet')),
  amount_atomic bigint NOT NULL CHECK (amount_atomic BETWEEN 1 AND 100000000),
  -- V1 charges zero platform fees. Wallet gas is paid separately on Arc.
  fee_atomic bigint GENERATED ALWAYS AS (0::bigint) STORED,
  total_amount_atomic bigint GENERATED ALWAYS AS (amount_atomic) STORED,
  source_start_id uuid UNIQUE,
  payment_request_id uuid UNIQUE REFERENCES rails_payment_requests(id),
  idempotency_key uuid NOT NULL,
  request_fingerprint text NOT NULL,
  challenge_nonce text NOT NULL UNIQUE,
  status text NOT NULL CHECK (status IN ('AWAITING_AUTHORIZATION','AUTHORIZED','SUBMITTED','PROCESSING','SETTLED','CANCELLED','EXPIRED','FAILED','REQUIRES_REVIEW','REORG_DETECTED','RECONCILIATION_REQUIRED')),
  expiry_recorded boolean NOT NULL DEFAULT false,
  authorized_at timestamptz,
  authorization_digest text,
  transaction_nonce bigint CHECK (transaction_nonce >= 0),
  anchor_block bigint,
  scan_cursor bigint,
  estimated_network_fee_wei numeric(78,0),
  reference text,
  block_number bigint,
  block_hash text,
  submitted_at timestamptz,
  settled_at timestamptz,
  next_check_at timestamptz NOT NULL DEFAULT now(),
  reconciliation_token uuid,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL DEFAULT now() + interval '15 minutes',
  CHECK (sender_id <> recipient_id AND sender_address <> recipient_address),
  CHECK ((authorized_at IS NULL) = (authorization_digest IS NULL)),
  CHECK (provider <> 'arc-testnet' OR authorized_at IS NULL OR (transaction_nonce IS NOT NULL AND anchor_block IS NOT NULL)),
  CHECK (status NOT IN ('AUTHORIZED','SUBMITTED','PROCESSING','SETTLED','REORG_DETECTED','RECONCILIATION_REQUIRED','FAILED') OR authorized_at IS NOT NULL),
  CHECK (status <> 'SETTLED' OR (reference IS NOT NULL AND settled_at IS NOT NULL)),
  CHECK (reference IS NULL OR ((provider='arc-testnet' AND reference ~ '^0x[0-9a-f]{64}$') OR (provider='mock' AND reference='sim-' || id::text))),
  UNIQUE (sender_id,idempotency_key),
  UNIQUE (provider,reference)
);
-- Authorization locks the owning user's row before reserving a nonce. A
-- previously expired reservation may still produce canonical evidence.
CREATE INDEX rails_active_payment_nonce ON rails_payments(sender_address,transaction_nonce)
  WHERE provider='arc-testnet' AND authorized_at IS NOT NULL;
CREATE INDEX rails_payments_sent ON rails_payments(sender_id,created_at DESC);
CREATE INDEX rails_payments_received ON rails_payments(recipient_id,created_at DESC);
CREATE INDEX rails_payments_reconcile ON rails_payments(next_check_at) WHERE provider='arc-testnet' AND authorized_at IS NOT NULL;
CREATE INDEX rails_payments_expiry ON rails_payments(expires_at) WHERE NOT expiry_recorded;

CREATE TABLE rails_payment_submissions (
  payment_id uuid NOT NULL REFERENCES rails_payments(id),
  tx_hash text NOT NULL CHECK (tx_hash ~ '^0x[0-9a-f]{64}$'),
  status text NOT NULL DEFAULT 'reported' CHECK (status IN ('reported','unrelated','bound','orphaned','discrepancy')),
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (payment_id,tx_hash)
);
CREATE UNIQUE INDEX rails_verified_chain_references ON rails_payment_submissions(tx_hash) WHERE status IN ('bound','orphaned');

CREATE TABLE rails_payment_risk (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  actor_id uuid REFERENCES rails_users(id),
  payment_id uuid REFERENCES rails_payments(id),
  decision text NOT NULL CHECK (decision IN ('ALLOW','DENY','REQUIRES_REVIEW')),
  reason_code text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION rails_validate_payment_update() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF ROW(NEW.id,NEW.sender_id,NEW.recipient_id,NEW.sender_identity_id,NEW.recipient_identity_id,
         NEW.sender_discord_id,NEW.recipient_discord_id,NEW.sender_destination_id,NEW.recipient_destination_id,
         NEW.sender_address,NEW.recipient_address,NEW.provider,NEW.amount_atomic,NEW.challenge_nonce,
         NEW.source_start_id,NEW.payment_request_id,NEW.idempotency_key,NEW.request_fingerprint,NEW.created_at,NEW.expires_at)
     IS DISTINCT FROM
     ROW(OLD.id,OLD.sender_id,OLD.recipient_id,OLD.sender_identity_id,OLD.recipient_identity_id,
         OLD.sender_discord_id,OLD.recipient_discord_id,OLD.sender_destination_id,OLD.recipient_destination_id,
         OLD.sender_address,OLD.recipient_address,OLD.provider,OLD.amount_atomic,OLD.challenge_nonce,
         OLD.source_start_id,OLD.payment_request_id,OLD.idempotency_key,OLD.request_fingerprint,OLD.created_at,OLD.expires_at)
     OR (OLD.authorized_at IS NOT NULL AND
       ROW(OLD.authorized_at,OLD.authorization_digest,OLD.anchor_block,OLD.transaction_nonce) IS DISTINCT FROM
       ROW(NEW.authorized_at,NEW.authorization_digest,NEW.anchor_block,NEW.transaction_nonce))
     OR (OLD.reference IS NOT NULL AND NEW.reference IS DISTINCT FROM OLD.reference AND OLD.status<>'REORG_DETECTED')
  THEN RAISE EXCEPTION 'Payment terms and verified references are immutable'; END IF;
  IF OLD.status = NEW.status THEN RETURN NEW; END IF;
  IF (CASE OLD.status
    WHEN 'AWAITING_AUTHORIZATION' THEN NEW.status IN ('AUTHORIZED','CANCELLED','EXPIRED','REQUIRES_REVIEW')
    WHEN 'AUTHORIZED' THEN NEW.status IN ('SUBMITTED','CANCELLED','EXPIRED','REQUIRES_REVIEW')
    WHEN 'SUBMITTED' THEN NEW.status IN ('PROCESSING','FAILED','RECONCILIATION_REQUIRED','REORG_DETECTED')
    WHEN 'PROCESSING' THEN NEW.status IN ('SETTLED','FAILED','RECONCILIATION_REQUIRED','REORG_DETECTED')
    WHEN 'SETTLED' THEN NEW.status IN ('REORG_DETECTED','RECONCILIATION_REQUIRED')
    WHEN 'FAILED' THEN NEW.status='REORG_DETECTED'
    WHEN 'REORG_DETECTED' THEN NEW.status IN ('PROCESSING','FAILED','RECONCILIATION_REQUIRED')
    WHEN 'RECONCILIATION_REQUIRED' THEN NEW.status IN ('PROCESSING','FAILED','REORG_DETECTED')
    WHEN 'REQUIRES_REVIEW' THEN NEW.status IN ('CANCELLED','EXPIRED','RECONCILIATION_REQUIRED')
    WHEN 'CANCELLED' THEN NEW.status='RECONCILIATION_REQUIRED'
    WHEN 'EXPIRED' THEN NEW.status='RECONCILIATION_REQUIRED'
    ELSE false END) THEN RETURN NEW; END IF;
  RAISE EXCEPTION 'Invalid payment status transition % -> %',OLD.status,NEW.status;
END; $$;
CREATE TRIGGER rails_payment_update_guard BEFORE UPDATE ON rails_payments
  FOR EACH ROW EXECUTE FUNCTION rails_validate_payment_update();
