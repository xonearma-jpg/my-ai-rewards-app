# TrainAI Rust training workspace

This workspace is an additive Model Studio backend scaffold. The existing Cloudflare Worker, D1 contributor platform, surveys, wallet, rewards, payout approval flow, and Model Studio frontend remain separate and unchanged.

## Crates
- `trainai-core`: serializable job, hyperparameter, status and telemetry domain types; TOML manifest parsing.
- `trainai-api`: Axum REST endpoints and per-job WebSocket telemetry.
- `trainai-worker`: async scheduler, simulated TrainerEngine, cancellation and emergency-checkpoint hook.
- `trainai-storage`: SQLx PostgreSQL repository and object-storage abstraction.

## Run locally
1. Install Rust stable and PostgreSQL.
2. Create a database named `trainai`.
3. Copy `crates/api/.env.example` to `.env` and set `DATABASE_URL`.
4. Run: `cargo run -p trainai-api`.
5. Create a job: `curl -X POST http://127.0.0.1:8788/jobs -H 'content-type: application/json' -d '{}'`.
6. Inspect it at `GET /jobs/{id}`; stop it with `POST /jobs/{id}/stop`.
7. Connect to `ws://127.0.0.1:8788/ws/jobs/{id}/telemetry`.

## Important boundaries
- The current trainer is a deterministic simulation. It does not allocate a GPU or load a model.
- The local checkpoint adapter returns a development URI and does not write a real safetensors file. Replace it with a durable R2/S3-compatible implementation before production use.
- Parquet access is an interface boundary; a production dataset adapter is still required.
- PostgreSQL is a separate local backend dependency and is not connected to the existing Cloudflare D1 database.
- CORS is permissive for local scaffolding only. Restrict allowed origins before exposure.
- This is not an unhackable or production-ready training service. Add authentication, authorization, quotas, tenant isolation, secret management, resource limits, and load testing before real workloads.
- Existing Worker routes and user records are not migrated or modified by this workspace.
