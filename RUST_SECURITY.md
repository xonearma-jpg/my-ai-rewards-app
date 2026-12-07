# TrainAI Rust security core

The preview branch integrates a deterministic Rust WebAssembly security core with the existing Cloudflare Worker.

## Rust responsibilities

- Validate withdrawal amounts and available balance using signed 64-bit integers.
- Validate survey answer choice enums.
- Bound task-attempt elapsed time.
- Reject zero, negative, or excessive survey rewards (maximum 1,000,000 UGX).
- Validate bounded lengths and session TTL values.

The Worker remains responsible for HTTP routing, authentication, authorization, CSRF/origin checks, D1 queries, conditional balance updates, and manual review. The database remains authoritative. Rust validation never replaces conditional D1 writes.

## Build locally

```sh
rustup target add wasm32-unknown-unknown
cd rust-security
cargo test
cargo build --release --target wasm32-unknown-unknown
cd ..
cp rust-security/target/wasm32-unknown-unknown/release/trainai_security_core.wasm security_core.wasm
```

Then use Wrangler local development or dry-run build. Do not deploy from this branch without explicit approval.

## Security boundary

This module is defense-in-depth, not a complete cybersecurity solution. See [SECURITY_OPERATIONS.md](./SECURITY_OPERATIONS.md) for Cloudflare configuration and remaining production requirements.
