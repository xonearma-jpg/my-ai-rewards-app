-- TrainAI internal virtual accounts. These are platform identifiers, not bank-issued accounts or external payment rails.
CREATE TABLE IF NOT EXISTS virtual_accounts (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE RESTRICT,
  account_number TEXT NOT NULL UNIQUE
    CHECK (
      length(account_number) = 13
      AND substr(account_number, 1, 3) = 'TAI'
      AND substr(account_number, 4) NOT GLOB '*[^0-9]*'
    ),
  currency TEXT NOT NULL DEFAULT 'UGX' CHECK (currency = 'UGX'),
  account_type TEXT NOT NULL DEFAULT 'internal_wallet' CHECK (account_type = 'internal_wallet'),
  status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'closed')),
  created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
  updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
CREATE INDEX IF NOT EXISTS idx_virtual_accounts_status ON virtual_accounts(status);

-- Give every existing user a stable, unique internal account number.
INSERT INTO virtual_accounts (id, user_id, account_number, currency, account_type, status)
SELECT lower(hex(randomblob(16))), id,
       'TAI' || printf('%010d', ROW_NUMBER() OVER (ORDER BY created_at, id)),
       'UGX', 'internal_wallet', 'active'
FROM users
WHERE NOT EXISTS (
  SELECT 1 FROM virtual_accounts va WHERE va.user_id = users.id
);
