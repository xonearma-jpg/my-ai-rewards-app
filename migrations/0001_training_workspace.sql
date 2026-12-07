CREATE TABLE IF NOT EXISTS training_jobs (
  id UUID PRIMARY KEY,
  status TEXT NOT NULL CHECK (status IN ('queued','running','stopping','completed','cancelled','failed')),
  hyperparameters JSONB NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS training_jobs_status_created_idx ON training_jobs(status, created_at DESC);

CREATE TABLE IF NOT EXISTS training_metrics (
  id BIGSERIAL PRIMARY KEY,
  job_id UUID NOT NULL REFERENCES training_jobs(id) ON DELETE CASCADE,
  step BIGINT NOT NULL,
  epoch INTEGER NOT NULL,
  train_loss DOUBLE PRECISION NOT NULL,
  val_loss DOUBLE PRECISION,
  vram_mb BIGINT NOT NULL,
  tokens_per_sec DOUBLE PRECISION NOT NULL,
  emitted_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS training_metrics_job_step_idx ON training_metrics(job_id, step DESC);

CREATE TABLE IF NOT EXISTS model_checkpoints (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  job_id UUID NOT NULL REFERENCES training_jobs(id) ON DELETE CASCADE,
  object_uri TEXT NOT NULL,
  format TEXT NOT NULL DEFAULT 'safetensors',
  created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
