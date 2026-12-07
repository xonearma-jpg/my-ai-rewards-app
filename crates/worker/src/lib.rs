use chrono::Utc;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio::time::{sleep, Duration};
use tokio_util::sync::CancellationToken;
use trainai_core::{JobStatus, TelemetryTick, TrainingJob};
use trainai_storage::{CheckpointStore, PgJobRepository};
use tracing::{error, info};
use uuid::Uuid;

#[derive(Debug, thiserror::Error)]
pub enum WorkerError {
    #[error("storage error: {0}")]
    Storage(#[from] sqlx::Error),
    #[error("checkpoint error: {0}")]
    Checkpoint(String),
}

#[async_trait::async_trait]
pub trait TrainerEngine: Send + Sync {
    async fn run(&self, job: TrainingJob, cancel: CancellationToken,
        telemetry: broadcast::Sender<TelemetryTick>, repo: PgJobRepository,
        checkpoints: Arc<dyn CheckpointStore>) -> Result<(), WorkerError>;
}

/// Deterministic mock loop for UI and API integration tests; it does not use a GPU.
pub struct SimulatedTrainer;

#[async_trait::async_trait]
impl TrainerEngine for SimulatedTrainer {
    async fn run(&self, job: TrainingJob, cancel: CancellationToken,
        telemetry: broadcast::Sender<TelemetryTick>, repo: PgJobRepository,
        checkpoints: Arc<dyn CheckpointStore>) -> Result<(), WorkerError> {
        repo.set_status(job.id, JobStatus::Running).await?;
        let total = job.hyperparameters.max_steps.unwrap_or(50).min(10_000);
        for step in 1..=total {
            tokio::select! {
                _ = cancel.cancelled() => {
                    // Emergency checkpoint is saved before the worker is marked cancelled.
                    checkpoints.save_safetensors(job.id, Vec::new()).await
                        .map_err(|e| WorkerError::Checkpoint(e.to_string()))?;
                    repo.set_status(job.id, JobStatus::Cancelled).await?;
                    info!(job_id=%job.id, "job cancelled after emergency checkpoint");
                    return Ok(());
                }
                _ = sleep(Duration::from_millis(500)) => {}
            }
            let tick = TelemetryTick {
                job_id: job.id, step, epoch: ((step - 1) / 10 + 1) as u32,
                train_loss: 1.2 / (1.0 + step as f64 * 0.025),
                val_loss: Some(1.3 / (1.0 + step as f64 * 0.02)),
                vram_mb: 2048 + (step % 8) * 64,
                tokens_per_sec: 850.0 + (step % 11) as f64 * 7.0,
                emitted_at: Utc::now(),
            };
            if let Err(e) = repo.save_tick(&tick).await {
                error!(job_id=%job.id, error=%e, "metric persistence failed");
            }
            // Bounded broadcast: slow clients may lag, but cannot backpressure this loop.
            let _ = telemetry.send(tick);
        }
        repo.set_status(job.id, JobStatus::Completed).await?;
        Ok(())
    }
}

pub struct ScheduledJob { pub job: TrainingJob, pub cancellation: CancellationToken }

pub async fn scheduler_loop(mut rx: tokio::sync::mpsc::Receiver<ScheduledJob>,
    repo: PgJobRepository, telemetry: broadcast::Sender<TelemetryTick>,
    checkpoints: Arc<dyn CheckpointStore>) {
    while let Some(item) = rx.recv().await {
        let engine = SimulatedTrainer;
        let repo = repo.clone();
        let telemetry = telemetry.clone();
        let checkpoints = checkpoints.clone();
        tokio::spawn(async move {
            if let Err(error) = engine.run(item.job, item.cancellation, telemetry, repo, checkpoints).await {
                error!(%error, "training job failed");
            }
        });
    }
}

pub fn new_cancellation_token() -> (Uuid, CancellationToken) {
    (Uuid::new_v4(), CancellationToken::new())
}
