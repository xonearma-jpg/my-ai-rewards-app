use async_trait::async_trait;
use sqlx::PgPool;
use trainai_core::{Hyperparameters, JobStatus, TelemetryTick, TrainingJob};
use uuid::Uuid;

#[derive(Clone)]
pub struct PgJobRepository { pool: PgPool }

impl PgJobRepository {
    pub fn new(pool: PgPool) -> Self { Self { pool } }

    pub async fn create(&self, job: &TrainingJob) -> Result<(), sqlx::Error> {
        let hyperparameters = serde_json::to_value(&job.hyperparameters)
            .map_err(|e| sqlx::Error::Encode(Box::new(e)))?;
        sqlx::query("INSERT INTO training_jobs (id,status,hyperparameters,created_at) VALUES ($1,$2,$3,$4)")
            .bind(job.id).bind(status_text(&job.status))
            .bind(hyperparameters).bind(job.created_at).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn get(&self, id: Uuid) -> Result<Option<TrainingJob>, sqlx::Error> {
        let row = sqlx::query_as::<_, (Uuid,String,serde_json::Value,chrono::DateTime<chrono::Utc>)>(
            "SELECT id,status,hyperparameters,created_at FROM training_jobs WHERE id=$1")
            .bind(id).fetch_optional(&self.pool).await?;
        row.map(|(id,status,hp,created_at)| {
            let hyperparameters: Hyperparameters = serde_json::from_value(hp)
                .map_err(|e| sqlx::Error::Decode(Box::new(e)))?;
            Ok(TrainingJob { id, status: parse_status(&status), hyperparameters, created_at })
        }).transpose()
    }

    pub async fn set_status(&self, id: Uuid, status: JobStatus) -> Result<(), sqlx::Error> {
        sqlx::query("UPDATE training_jobs SET status=$2, updated_at=now() WHERE id=$1")
            .bind(id).bind(status_text(&status)).execute(&self.pool).await?;
        Ok(())
    }

    pub async fn save_tick(&self, tick: &TelemetryTick) -> Result<(), sqlx::Error> {
        sqlx::query("INSERT INTO training_metrics (job_id,step,epoch,train_loss,val_loss,vram_mb,tokens_per_sec,emitted_at) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
            .bind(tick.job_id).bind(tick.step as i64).bind(tick.epoch as i32)
            .bind(tick.train_loss).bind(tick.val_loss).bind(tick.vram_mb as i64)
            .bind(tick.tokens_per_sec).bind(tick.emitted_at)
            .execute(&self.pool).await?;
        Ok(())
    }
}

fn status_text(status: &JobStatus) -> &'static str {
    match status { JobStatus::Queued=>"queued", JobStatus::Running=>"running",
        JobStatus::Stopping=>"stopping", JobStatus::Completed=>"completed",
        JobStatus::Cancelled=>"cancelled", JobStatus::Failed=>"failed" }
}
fn parse_status(value: &str) -> JobStatus {
    match value { "running"=>JobStatus::Running, "stopping"=>JobStatus::Stopping,
        "completed"=>JobStatus::Completed, "cancelled"=>JobStatus::Cancelled,
        "failed"=>JobStatus::Failed, _=>JobStatus::Queued }
}

#[async_trait]
pub trait CheckpointStore: Send + Sync {
    async fn save_safetensors(&self, job_id: Uuid, bytes: Vec<u8>) -> Result<String, StorageError>;
    async fn read_parquet(&self, uri: &str) -> Result<Vec<u8>, StorageError>;
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("object storage operation failed: {0}")]
    Backend(String),
}

/// Local development adapter only. Replace with R2/S3-compatible storage for production.
pub struct LocalDevObjectStore;
#[async_trait]
impl CheckpointStore for LocalDevObjectStore {
    async fn save_safetensors(&self, job_id: Uuid, _bytes: Vec<u8>) -> Result<String, StorageError> {
        Ok(format!("dev-checkpoints/{job_id}/emergency.safetensors"))
    }
    async fn read_parquet(&self, uri: &str) -> Result<Vec<u8>, StorageError> {
        Err(StorageError::Backend(format!("Parquet reader adapter not configured for {uri}")))
    }
}
