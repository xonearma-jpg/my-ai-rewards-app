use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus { Queued, Running, Stopping, Completed, Cancelled, Failed }

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hyperparameters {
    pub learning_rate: f64,
    pub epochs: u32,
    pub batch_size: u32,
    pub gradient_accumulation: u32,
    pub max_steps: Option<u64>,
    pub model_name: String,
    pub dataset_uri: String,
}

impl Default for Hyperparameters {
    fn default() -> Self {
        Self { learning_rate: 0.0002, epochs: 3, batch_size: 4,
            gradient_accumulation: 1, max_steps: Some(100), model_name: "demo-model".into(),
            dataset_uri: "datasets/demo.parquet".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrainingJob {
    pub id: Uuid,
    pub status: JobStatus,
    pub hyperparameters: Hyperparameters,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TelemetryTick {
    pub job_id: Uuid,
    pub step: u64,
    pub epoch: u32,
    pub train_loss: f64,
    pub val_loss: Option<f64>,
    pub vram_mb: u64,
    pub tokens_per_sec: f64,
    pub emitted_at: DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
pub struct JobManifest { pub hyperparameters: Hyperparameters }

impl JobManifest {
    pub fn from_toml(input: &str) -> Result<Self, DomainError> {
        toml::from_str(input).map_err(|e| DomainError::Manifest(e.to_string()))
    }
}

#[derive(Debug, Error)]
pub enum DomainError {
    #[error("invalid training manifest: {0}")]
    Manifest(String),
    #[error("invalid job configuration: {0}")]
    Validation(String),
}
