# TrainAI internal account-to-account transfers

- Users can send UGX from their available TrainAI wallet balance to another active TrainAI virtual account.
- Transfers are internal ledger movements only. They do not touch bank accounts or mobile-money rails.
- `POST /api/virtual-account-transfer` authenticates the sender from the HttpOnly session cookie; client-supplied user IDs are ignored.
- A database trigger validates sender/recipient account status and funds, then performs sender debit, recipient credit, and both ledger entries as one SQLite statement/transaction.
- Each transfer has a unique `TAI-TRF-` reference and is recorded in `virtual_account_transfers` and `wallet_transactions`.
- Amount range: UGX 100 to 5,000,000 per transfer. Self-transfers are rejected.
- External deposits and withdrawals remain disabled unless a regulated bank/payment provider is configured.
