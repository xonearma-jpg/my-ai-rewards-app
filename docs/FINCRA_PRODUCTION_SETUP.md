# TrainAI.ug Fincra Production Integration

## Scope

This integration adds UGX mobile-money deposits through Fincra Checkout and administrator-controlled MTN/Airtel UGX payouts. It preserves the existing user table, available reward balances, wallet transaction history and withdrawal reservation flow.

The deployed application is a single Cloudflare Worker named worker.js, configured through wrangler.toml with D1 binding DB. The handlers are wired into the Worker's route map; standalone files under functions/api/ are retained as readable route implementations but are not the runtime entry point for this Worker.

## Production routes

- POST /api/deposit — authenticated user creates a Fincra UGX mobile-money checkout.
- GET /api/deposit-status?reference=... — authenticated user checks their own deposit status.
- POST /api/fincra-webhook — Fincra signed webhook receiver.
- GET /api/admin/fincra-payout — admin lists pending withdrawals.
- POST /api/admin/fincra-payout — admin explicitly sends a payout or reconciles an existing payout.
- /wallet.html — deposit and withdrawal UI.
- /admin-fincra-payouts.html — administrator payout UI.

Webhook URL after an approved deployment:
https://my-ai-rewards-app.xonearma.workers.dev/api/fincra-webhook

## Required Cloudflare Worker secrets / variables

Set these in the Worker environment, never in HTML or Git:

| Name | Type | Purpose |
|---|---|---|
| FINCRA_API_KEY | Secret | Fincra live API secret key |
| FINCRA_PUBLIC_KEY | Secret | Fincra live public key used by Checkout |
| FINCRA_WEBHOOK_SECRET | Secret | HMAC-SHA512 webhook signing secret |
| FINCRA_BUSINESS_ID | Variable | Fincra business ID |
| ADMIN_API_KEY | Existing secret | Existing TrainAI administrator authentication |

Do not paste keys into chat, source files, commits, issue comments, or browser storage. Obtain the live credentials from the Fincra dashboard. Live and test credentials are separate.

## Fincra merchant prerequisites

Before enabling live transactions, Fincra must approve TrainAI.ug for:
1. UGX mobile-money collections.
2. UGX mobile-money payouts / disbursements.
3. Sufficient live settlement balance and a verified settlement destination.
4. Any business/KYC documents or transaction limits required by Fincra.

The API integration cannot grant these permissions. A live API key alone does not prove that the merchant is approved for every rail.

## Webhook configuration

In the Fincra live dashboard, configure the webhook URL above and use the live webhook secret. The Worker verifies the signature header using HMAC-SHA512 before processing the event. Collection events are re-queried through Fincra's merchant-reference verification endpoint. Payout events are re-queried by customer reference. The browser redirect is never treated as proof of payment.

## Deposit and payout safety

- Deposit intents are created server-side and use a unique TrainAI merchant reference.
- Only a verified, successful UGX collection for the exact expected amount credits the available wallet.
- Wallet credits are protected by a unique transaction reference and a one-time pending-to-confirmed transition.
- Withdrawal requests continue to reserve the existing available balance.
- A payout is sent only after an administrator explicitly clicks Send via Fincra.
- A payout response of processing, a timeout, or an uncertain response does not release funds.
- Administrators must use Reconcile status before taking any further action on an uncertain payout.
- Only a definitive Fincra successful status marks a withdrawal paid.
- Only a definitive Fincra failed status triggers the one-time refund.
- The legacy manual withdrawal endpoint blocks manual processing once a Fincra payout has started.

## Database migration

The additive migration is migrations/0008_fincra_wallet.sql. It adds deposit and webhook tables and Fincra payout tracking columns to the existing withdrawal table. It does not delete or rewrite existing users, balances, tasks, or wallet transactions.

The migration has not been applied to any D1 database by this change. Review it against the target D1 schema before applying. It expects the existing wallet_journal_entries table created by the platform's journal migration.

## Multicurrency receiving accounts

UGX mobile-money deposits and payouts are the initial implementation. Fincra documents USD/EUR/GBP virtual-account products, but TrainAI must not issue customer-specific foreign receiving accounts until Fincra confirms in writing that the specific account types, currencies, merchant jurisdiction, customer KYC and settlement model are enabled for this Uganda-based merchant. That is a separate phase and is not activated by this integration.

## Release checklist (not executed)

1. Confirm Fincra live merchant approval and payout access.
2. Confirm the live API key, public key, business ID and webhook secret are available in the Fincra dashboard.
3. Review and apply migration 0008 to the intended D1 database only after approval.
4. Add the Worker secrets/variable using Cloudflare's secret management controls.
5. Configure the live webhook URL in Fincra.
6. Run a controlled low-value live collection and payout only after explicit release approval.
7. Confirm webhook delivery, status re-query, exact amount matching, idempotency, refund behavior and ledger balance.
8. Monitor pending/unknown payout references and reconcile them before any retry.

No Cloudflare secrets were changed, no D1 migration was applied, no payment was initiated and no deployment was performed while preparing this branch.
