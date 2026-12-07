-- Provider-neutral payment intent and webhook idempotency records.
-- No provider is activated by this migration; credentials and verified webhooks are required.
CREATE TABLE IF NOT EXISTS club_payment_intents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  plan_code TEXT NOT NULL REFERENCES club_plans(plan_code),
  amount_ugx INTEGER NOT NULL CHECK (amount_ugx > 0),
  payment_method TEXT NOT NULL CHECK (payment_method IN ('MTN','AIRTEL','BANK')),
  provider TEXT NOT NULL CHECK (provider IN ('mtn_momo','airtel_money','bank_manual')),
  idempotency_key TEXT NOT NULL UNIQUE,
  provider_transaction_id TEXT UNIQUE,
  payment_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (payment_status IN ('pending','confirmed','failed','expired','cancelled')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  confirmed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_club_payment_intents_user
  ON club_payment_intents(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS club_payment_provider_events (
  id TEXT PRIMARY KEY,
  provider TEXT NOT NULL CHECK (provider IN ('mtn_momo','airtel_money')),
  provider_event_id TEXT NOT NULL,
  payment_intent_id TEXT REFERENCES club_payment_intents(id),
  received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  processed_at TEXT,
  processing_status TEXT NOT NULL DEFAULT 'received'
    CHECK (processing_status IN ('received','processed','ignored','failed')),
  UNIQUE (provider, provider_event_id)
);
