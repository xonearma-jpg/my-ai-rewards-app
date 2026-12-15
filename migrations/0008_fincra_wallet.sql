-- Fincra production payment integration for TrainAI.ug.
-- Additive only: preserves existing users, reward balances, transactions and withdrawal requests.

ALTER TABLE withdrawal_requests ADD COLUMN fincra_customer_reference TEXT;
ALTER TABLE withdrawal_requests ADD COLUMN fincra_reference TEXT;
ALTER TABLE withdrawal_requests ADD COLUMN fincra_payout_id TEXT;
ALTER TABLE withdrawal_requests ADD COLUMN fincra_payout_status TEXT NOT NULL DEFAULT 'not_started'
  CHECK (fincra_payout_status IN ('not_started','initiating','processing','successful','failed','unknown'));
ALTER TABLE withdrawal_requests ADD COLUMN fincra_payout_attempted_at TEXT;
ALTER TABLE withdrawal_requests ADD COLUMN fincra_payout_updated_at TEXT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_withdrawals_fincra_customer_reference
  ON withdrawal_requests(fincra_customer_reference)
  WHERE fincra_customer_reference IS NOT NULL;

CREATE TABLE IF NOT EXISTS wallet_deposits (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  provider TEXT NOT NULL DEFAULT 'fincra' CHECK (provider = 'fincra'),
  amount_ugx INTEGER NOT NULL CHECK (amount_ugx > 0),
  currency TEXT NOT NULL DEFAULT 'UGX' CHECK (currency = 'UGX'),
  merchant_reference TEXT NOT NULL UNIQUE,
  provider_reference TEXT UNIQUE,
  provider_transaction_id TEXT UNIQUE,
  checkout_url TEXT,
  payment_status TEXT NOT NULL DEFAULT 'pending'
    CHECK (payment_status IN ('pending','confirmed','failed','expired')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  confirmed_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_wallet_deposits_user_created
  ON wallet_deposits(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS fincra_webhook_events (
  id TEXT PRIMARY KEY,
  event_key TEXT NOT NULL UNIQUE,
  event_type TEXT NOT NULL,
  provider_reference TEXT,
  merchant_reference TEXT,
  received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
  processed_at TEXT,
  processing_status TEXT NOT NULL DEFAULT 'received'
    CHECK (processing_status IN ('received','processed','ignored','failed'))
);

CREATE INDEX IF NOT EXISTS idx_fincra_webhook_events_received
  ON fincra_webhook_events(received_at DESC);

-- Deposits add an available-wallet liability and a matching Fincra clearing debit.
CREATE TRIGGER IF NOT EXISTS trg_fincra_deposit_journal
AFTER INSERT ON wallet_transactions
WHEN NEW.transaction_type = 'deposit'
BEGIN
  INSERT OR IGNORE INTO wallet_journal_entries
    (id, transaction_id, user_id, account_code, entry_side, amount_ugx, reference)
  VALUES
    (lower(hex(randomblob(16))), NEW.id, NEW.user_id, 'fincra_clearing', 'debit', NEW.amount_ugx, NEW.reference),
    (lower(hex(randomblob(16))), NEW.id, NEW.user_id, 'user_available_liability', 'credit', NEW.amount_ugx, NEW.reference);
END;
