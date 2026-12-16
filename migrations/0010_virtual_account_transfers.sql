-- Internal UGX transfers between TrainAI users. No external payment rails are implied.
CREATE TABLE IF NOT EXISTS virtual_account_transfers (
  id TEXT PRIMARY KEY,
  sender_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  recipient_user_id TEXT NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
  amount_ugx INTEGER NOT NULL CHECK (amount_ugx > 0),
  currency TEXT NOT NULL DEFAULT 'UGX' CHECK (currency = 'UGX'),
  reference TEXT NOT NULL UNIQUE,
  narration TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'completed' CHECK (status IN ('completed')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  CHECK (sender_user_id <> recipient_user_id)
);
CREATE INDEX IF NOT EXISTS idx_va_transfers_sender_created ON virtual_account_transfers(sender_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_va_transfers_recipient_created ON virtual_account_transfers(recipient_user_id, created_at DESC);

CREATE TRIGGER IF NOT EXISTS trg_va_transfer_validate
BEFORE INSERT ON virtual_account_transfers
BEGIN
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM users u
    JOIN virtual_accounts va ON va.user_id = u.id
    WHERE u.id = NEW.sender_user_id
      AND u.account_status = 'active'
      AND u.available_balance_ugx >= NEW.amount_ugx
      AND va.status = 'active'
  ) THEN RAISE(ABORT, 'insufficient sender balance or sender account unavailable') END;
  SELECT CASE WHEN NOT EXISTS (
    SELECT 1 FROM users u
    JOIN virtual_accounts va ON va.user_id = u.id
    WHERE u.id = NEW.recipient_user_id
      AND u.account_status = 'active'
      AND va.status = 'active'
  ) THEN RAISE(ABORT, 'transfer recipient account unavailable') END;
END;

-- The transfer row, balance updates, wallet history, and double-entry journal
-- are committed or rolled back together by SQLite's trigger transaction.
CREATE TRIGGER IF NOT EXISTS trg_va_transfer_post
AFTER INSERT ON virtual_account_transfers
BEGIN
  UPDATE users
     SET available_balance_ugx = available_balance_ugx - NEW.amount_ugx,
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
   WHERE id = NEW.sender_user_id;
  UPDATE users
     SET available_balance_ugx = available_balance_ugx + NEW.amount_ugx,
         updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
   WHERE id = NEW.recipient_user_id;

  INSERT INTO wallet_transactions
    (id, user_id, transaction_type, amount_ugx, balance_bucket, transaction_status, reference, notes)
  VALUES
    (lower(hex(randomblob(16))), NEW.sender_user_id, 'adjustment', NEW.amount_ugx, 'available', 'completed', NEW.reference || '-OUT',
     'Internal transfer sent to TrainAI account ending ' || substr((SELECT account_number FROM virtual_accounts WHERE user_id = NEW.recipient_user_id), -4) || CASE WHEN NEW.narration = '' THEN '' ELSE ' · ' || NEW.narration END);
  INSERT INTO wallet_transactions
    (id, user_id, transaction_type, amount_ugx, balance_bucket, transaction_status, reference, notes)
  VALUES
    (lower(hex(randomblob(16))), NEW.recipient_user_id, 'adjustment', NEW.amount_ugx, 'available', 'completed', NEW.reference || '-IN',
     'Internal transfer received from TrainAI account ending ' || substr((SELECT account_number FROM virtual_accounts WHERE user_id = NEW.sender_user_id), -4) || CASE WHEN NEW.narration = '' THEN '' ELSE ' · ' || NEW.narration END);

  -- Balanced clearing entries: sender liability decreases, recipient liability increases.
  INSERT INTO wallet_journal_entries
    (id, transaction_id, user_id, account_code, entry_side, amount_ugx, reference)
  SELECT lower(hex(randomblob(16))), id, NEW.sender_user_id, 'user_available_liability',
         'debit', NEW.amount_ugx, NEW.reference || '-OUT'
    FROM wallet_transactions WHERE reference = NEW.reference || '-OUT';
  INSERT INTO wallet_journal_entries
    (id, transaction_id, user_id, account_code, entry_side, amount_ugx, reference)
  SELECT lower(hex(randomblob(16))), id, NEW.sender_user_id, 'internal_transfer_clearing',
         'credit', NEW.amount_ugx, NEW.reference || '-OUT'
    FROM wallet_transactions WHERE reference = NEW.reference || '-OUT';

  INSERT INTO wallet_journal_entries
    (id, transaction_id, user_id, account_code, entry_side, amount_ugx, reference)
  SELECT lower(hex(randomblob(16))), id, NEW.recipient_user_id, 'internal_transfer_clearing',
         'debit', NEW.amount_ugx, NEW.reference || '-IN'
    FROM wallet_transactions WHERE reference = NEW.reference || '-IN';
  INSERT INTO wallet_journal_entries
    (id, transaction_id, user_id, account_code, entry_side, amount_ugx, reference)
  SELECT lower(hex(randomblob(16))), id, NEW.recipient_user_id, 'user_available_liability',
         'credit', NEW.amount_ugx, NEW.reference || '-IN'
    FROM wallet_transactions WHERE reference = NEW.reference || '-IN';
END;
