# TrainAI Internal Virtual Accounts

## What this feature is
TrainAI assigns every user a unique internal virtual account identifier in the format `TAI##########`. It is linked one-to-one with the user's UGX wallet and is displayed in the wallet page.

These identifiers are **not bank accounts, mobile-money numbers, paybills, or payment-provider virtual accounts**. They cannot receive external money. External collections and payouts still require a licensed payment provider or bank integration.

## Data model
- `virtual_accounts`: one unique account per user, UGX currency, internal_wallet type, active/suspended/closed status.
- Existing `users.available_balance_ugx` remains the available wallet balance.
- Existing `wallet_transactions` remains the transaction ledger and source of transaction history.

## Provisioning
- Migration `0009_trainai_virtual_accounts.sql` creates the table and backfills one account per existing user.
- New registrations create the user, session, welcome-bonus ledger row, and virtual account in one D1 batch.
- `/api/user` returns the signed-in user's virtual account number and currency.
- `/wallet.html` displays the account number, copy action, UGX balance, withdrawal request form, and ledger.

## Safety
- Account numbers are identifiers only; no client endpoint can credit a wallet by submitting an account number.
- Wallet credits must continue to originate from verified task approvals, provider-confirmed deposits, or an authenticated administrative adjustment process.
- Never advertise these identifiers as bank-issued accounts or as capable of receiving direct bank/mobile-money transfers.

## Release checklist
1. Review the migration and code changes.
2. Back up the production D1 database.
3. Apply migration `0009_trainai_virtual_accounts.sql` to the intended D1 database.
4. Deploy only after explicit release approval.
5. Verify one existing account and one new registration, then verify cross-user account isolation.
