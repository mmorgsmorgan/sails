CREATE TABLE rails_wallet_action_proofs (
  session_id uuid NOT NULL REFERENCES rails_sessions(id) ON DELETE CASCADE,
  action text NOT NULL,
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (session_id,action,expires_at)
);
CREATE INDEX rails_wallet_action_proof_expiry ON rails_wallet_action_proofs(expires_at);
