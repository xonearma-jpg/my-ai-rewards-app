# TrainAI Rust security core

The preview branch integrates a small Rust WebAssembly security core with the existing Cloudflare Worker.

## Responsibilities

- Rust validates withdrawal amount/balance/minimum constraints using signed 64-bit integers.
- Rust validates the allowed survey choice enum.
- The Worker remains responsible for authentication, authorization, CSRF/origin checks, D1 queries, conditional balance updates, and manual review.
- The database remains authoritative. A Rust validation result never replaces the conditional D1 balance update.
- Survey publication remains controlled by the existing administrator approval workflow.

## Build locally

Install Rust and the WebAssembly target:

```sh
rustup target add wasm32-unknown-unknown
cd rust-security
cargo test
cargo build --release --target wasm32-unknown-unknown
cd ..
cp rust-security/target/wasm32-unknown-unknown/release/trainai_security_core.wasm security_core.wasm
```

Then use Wrangler's local development or dry-run build. Do not deploy from this branch without explicit approval.

## Security boundary

This module is defense-in-depth, not a complete cybersecurity solution. Keep secrets in Cloudflare secrets, enable Cloudflare WAF/rate limiting at the account zone, review D1 access controls, and test authentication/admin authorization before production release.
