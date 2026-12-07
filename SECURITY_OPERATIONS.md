# TrainAI security operations

This document describes controls required before any production release. The rebuild branch is not deployed.

## Edge and request controls implemented in the Worker

- API accepts only GET and POST, rejects non-JSON POST bodies, and caps request bodies at 32 KiB.
- Cookie-authenticated state-changing requests must have a same-origin Origin header or same-origin Fetch Metadata.
- Responses add CSP, HSTS on HTTPS, frame denial, MIME sniffing protection, Permissions Policy, and no-store caching.
- Authentication endpoints call an optional Cloudflare Rate Limiting binding named `AUTH_LIMITER`.
- Admin bearer credentials must be at least 32 characters and are compared using fixed-length SHA-256 digests.
- New password hashes use PBKDF2-HMAC-SHA-256 with 310,000 iterations. Existing PBKDF2 hashes remain verifiable.
- Rust WebAssembly validates survey answer choices, task timing, reward bounds, session TTL bounds, and withdrawal amounts.

## Required Cloudflare dashboard setup

1. Create a Cloudflare Workers Rate Limiting binding named `AUTH_LIMITER` for the Worker.
2. Start with a conservative policy such as 5 authentication requests per IP per 60 seconds. Adjust after observing legitimate traffic.
3. Restrict `/api/admin/*` with Cloudflare Access or an equivalent network access policy. Keep the Worker API key as a second factor.
4. Store `ADMIN_API_KEY` as a Worker secret, not in source control. Use a randomly generated value with at least 32 characters; 32 random bytes or more is recommended.
5. Keep D1 backups enabled and review Worker/D1 logs for unexpected errors and authorization failures.

The binding is optional in local builds so the existing Worker can still be previewed without provisioning new Cloudflare resources. Authentication rate limiting is not active until the binding is configured.

## Database and money safety

- No production D1 migration is included or executed by this branch.
- D1 remains the authoritative source of balances and transaction state.
- Withdrawal requests remain pending until manual administrator review.
- Mark a withdrawal paid only after an actual Mobile Money transfer is confirmed.
- Survey submissions remain pending until an administrator approves or rejects them. There is no automatic publication or automatic reward release.
- Do not manually edit balances. Investigate the ledger and request history first.

## Build and verification

GitHub Actions runs Rust unit tests, builds the `wasm32-unknown-unknown` artifact, stages it for Wrangler, and runs Wrangler's dry-run bundle validation. This workflow does not deploy.

## Known limitations before production

- The existing application orchestration and D1 access remain in the Cloudflare Worker JavaScript layer; Rust is the compiled security and business-rule core, not yet a complete Rust HTTP/D1 worker rewrite.
- Admin identity is still based on a shared Worker secret unless Cloudflare Access is configured in front of the admin routes.
- The optional rate-limit binding must be configured in Cloudflare before brute-force protection is active.
- CSP allows inline scripts/styles for compatibility with the current single-file application. A future frontend build should remove inline execution and tighten CSP further.
- Conduct a full independent penetration test and dependency review before handling real user balances or payments.
