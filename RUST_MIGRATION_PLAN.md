# TrainAI Rust migration plan

## Safety boundary

- Work only on `security-rust-rebuild`.
- Keep `main` and the currently working preview Worker untouched until feature parity is demonstrated.
- Do not deploy this crate, change remote D1 resources, run migrations against a remote database, create payment credentials, or enable automatic payouts.
- Survey publication remains draft-only until an administrator approves it.
- Survey submissions remain pending until a human review decision.
- Mobile Money payout requests remain manual; an administrator confirms a transfer only after it has actually been sent.

## Target architecture

1. **Cloudflare Worker backend:** Rust using Cloudflare's `workers-rs` SDK. D1 is accessed through the existing `DB` binding. Rust owns routing, request validation, sessions, authorization, task submission, review, wallet ledger, withdrawals, support, referrals, and audit events.
2. **Browser application:** Rust compiled to WebAssembly for application state and interaction. A minimal HTML document remains necessary because browsers render web pages through a document/DOM. The aim is no handwritten application logic in HTML or JavaScript.
3. **Build/runtime glue:** Cloudflare's Rust Worker toolchain generates the small JavaScript/Wasm loader required by the Workers runtime. This generated glue is not handwritten business logic.
4. **Existing infrastructure:** Cloudflare Workers and D1 remain the target. No new paid hosting or external database is introduced.

## Existing application surface to port

API routes discovered in the current Worker:

- `/api/register`, `/api/login`, `/api/auth`, `/api/logout`
- `/api/user`, `/api/dashboard`, `/api/tasks`, `/api/tasks/start`
- `/api/submit`, `/api/submissions`
- `/api/withdraw`, `/api/withdrawals`, `/api/profile`
- `/api/referrals`, `/api/support`
- `/api/admin/review`, `/api/admin/withdrawals`

Browser routes/features to preserve:

- Public home and authentication
- Contributor dashboard and profile/settings
- AI task discovery, task start, answer submission
- Wallet, statements, withdrawal request and receipt
- Support and referrals
- Administrator survey review and withdrawal review

## Migration gates

Each route is ported in small groups and must pass unit/integration tests before traffic is switched. Test account isolation, cookie/session lifecycle, CSRF/origin checks, password hashing, authorization, duplicate submissions, reward idempotency, ledger balance invariants, withdrawal limits, admin-only review, and audit logging.

The Rust crate currently contains only a read-only D1 health-check endpoint. It is not a replacement for the existing Worker and must not be deployed or routed user traffic yet. The legacy Worker remains the functioning preview until the Rust implementation passes parity tests.
