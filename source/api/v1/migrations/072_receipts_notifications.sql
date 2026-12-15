CREATE TABLE rails_inbound_receipts (
  user_id uuid NOT NULL REFERENCES rails_users(id),
  tx_hash text NOT NULL CHECK (tx_hash ~ '^0x[a-f0-9]{64}$'),
  log_index integer NOT NULL CHECK (log_index>=0),
  sender_address text NOT NULL CHECK (sender_address ~ '^0x[a-f0-9]{40}$'),
  recipient_address text NOT NULL CHECK (recipient_address ~ '^0x[a-f0-9]{40}$'),
  amount_atomic numeric(78,0) NOT NULL CHECK (amount_atomic>0),
  block_number bigint NOT NULL,
  block_hash text NOT NULL CHECK (block_hash ~ '^0x[a-f0-9]{64}$'),
  checked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id,tx_hash,log_index)
);
CREATE INDEX rails_inbound_receipts_recent ON rails_inbound_receipts(user_id,checked_at DESC);

CREATE TABLE rails_notifications (
  id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES rails_users(id),
  kind text NOT NULL CHECK (kind IN ('request.received','request.accepted','request.declined','payment.settled','payment.failed','payment.reorg_detected')),
  resource_id uuid NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  read_at timestamptz,
  UNIQUE(user_id,kind,resource_id)
);
CREATE INDEX rails_notifications_recent ON rails_notifications(user_id,id DESC);
