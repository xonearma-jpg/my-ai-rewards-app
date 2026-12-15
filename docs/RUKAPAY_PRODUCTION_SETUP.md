# TrainAI.ug RukaPay Production Integration

## Provider and scope

RukaPay is the payment provider for TrainAI.ug on this branch. The integration uses the documented production Gateway API host only:
- https://api.rukapay.net/api/v1/gateway/process-transfer
- https://api.rukapay.net/api/v1/gateway/validate-beneficiary
- GET /transactions/{transactionIdOrPartnerReference}/status

It supports UGX collections from MTN/Airtel and administrator-controlled MTN/Airtel payouts. Existing users, earned rewards, wallet balances, withdrawal requests and transaction history are retained.

## Runtime configuration

Set this Cloudflare Worker secret:
- RUKAPAY_API_KEY — live partner API key from the RukaPay partner dashboard.

Keep the existing ADMIN_API_KEY secret for administrator endpoints. Never put either key in frontend code, Git, chat, or client storage. RukaPay documents x-api-key authentication. Some partner accounts may require the optional one-time bearer token flow; confirm the account auth mode with RukaPay before go-live.

## Routes

- POST /api/deposit — authenticated customer initiates PARTNER_COLLECT_MNO.
- GET /api/deposit-status?reference=... — authenticated customer checks and reconciles their own deposit.
- POST /api/rukapay-webhook — RukaPay callback receiver; callback body is not trusted for settlement.
- GET /api/admin/rukapay-payout — administrator lists pending withdrawal requests.
- POST /api/admin/rukapay-payout — administrator sends a payout or reconciles an existing reference.
- /wallet.html — customer deposit and withdrawal interface.
- /admin-rukapay-payouts.html — administrator payout control page.

Callback URL to configure in the RukaPay partner dashboard:
https://my-ai-rewards-app.xonearma.workers.dev/api/rukapay-webhook

## Transaction safety

RukaPay's published webhook example documents partnerReference/status/transactionId and does not document a cryptographic signature header. Therefore, the callback payload is never trusted as payment proof. The Worker re-queries the transaction using its server-held API key and partnerReference before changing any wallet state. Confirm with RukaPay whether webhook IP allowlisting or a signature feature is available for this partner account.

Deposits are credited only after a server-side status lookup reports SUCCESS and the exact UGX amount and currency match the pending deposit intent. Each intent has a unique partnerReference. Wallet transaction references are unique and duplicate callbacks do not create a second credit.

Withdrawals remain reserved in the existing TrainAI wallet. Before sending, the payout handler validates the beneficiary with PARTNER_SEND_MNO, then sends once with a unique partnerReference. A timeout or ambiguous result marks the payout unknown; administrators must reconcile that same reference rather than resend. Only verified SUCCESS marks the withdrawal paid. Only verified FAILED triggers a one-time refund.

RukaPay status lookup is documented as accepting transaction ID, partnerReference, reference, or externalReference. All status checks are scoped to the partner account.

## D1 migration

migrations/0008_rukapay_wallet.sql is additive. It adds RukaPay tracking columns to withdrawal_requests, wallet_deposits, webhook event storage, and the deposit journal trigger. It has NOT been applied to any D1 database. Review the target database and migration history before applying. Do not run it twice or run the old Fincra migration.

## Production activation prerequisites

1. Obtain an active RukaPay partner account and live API key.
2. Confirm the account is enabled for both PARTNER_COLLECT_MNO and PARTNER_SEND_MNO on MTN and Airtel, with production settlement/payout float available.
3. Confirm whether the partner account uses API_KEY_ONLY or API_KEY_AND_TOKEN authentication.
4. Confirm webhook signature/IP allowlisting options and callback delivery/retry policy.
5. Add RUKAPAY_API_KEY as a Cloudflare Worker secret.
6. Apply the reviewed D1 migration only after release approval.
7. Configure the callback URL in RukaPay.
8. Conduct controlled low-value production tests only after explicit release approval.

No API key was added, no D1 migration was applied, no transaction was initiated, and no deployment was performed during this work.
