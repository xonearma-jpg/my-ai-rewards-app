mod telemetry_layer;

use axum::{extract::{Path, State, ws::{Message, WebSocket, WebSocketUpgrade}}, http::StatusCode, response::{IntoResponse, Response}, routing::{get, post}, Json, Router};
use chrono::Utc;
use serde::Deserialize;
use sqlx::postgres::PgPoolOptions;
use std::{collections::HashMap, net::SocketAddr, sync::Arc};
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio_util::sync::CancellationToken;
use tower_http::{cors::CorsLayer, trace::TraceLayer};
use tracing::{error, info};
use trainai_core::{Hyperparameters, JobStatus, TelemetryTick, TrainingJob};
use trainai_storage::{LocalDevObjectStore, PgJobRepository};
use trainai_worker::{scheduler_loop, ScheduledJob};
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    repo: PgJobRepository,
    scheduler: mpsc::Sender<ScheduledJob>,
    telemetry: broadcast::Sender<TelemetryTick>,
    cancellations: Arc<Mutex<HashMap<Uuid, CancellationToken>>>,
}

#[derive(Debug)]
struct ApiError(StatusCode, String);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response { (self.0, Json(serde_json::json!({"error":self.1}))).into_response() }
}
impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        error!(%error, "database operation failed");
        Self(StatusCode::INTERNAL_SERVER_ERROR, "Database operation failed".into())
    }
}

#[derive(Deserialize)]
struct CreateJob { #[serde(default)] hyperparameters: Hyperparameters }

async fn create_job(State(state): State<AppState>, Json(input): Json<CreateJob>) -> Result<impl IntoResponse, ApiError> {
    let hp = input.hyperparameters;
    if !hp.learning_rate.is_finite() || hp.learning_rate <= 0.0 || hp.learning_rate > 1.0 ||
       hp.epochs == 0 || hp.epochs > 1000 || hp.batch_size == 0 || hp.batch_size > 4096 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "Invalid hyperparameters".into()));
    }
    let job = TrainingJob { id: Uuid::new_v4(), status: JobStatus::Queued, hyperparameters: hp, created_at: Utc::now() };
    state.repo.create(&job).await?;
    let token = CancellationToken::new();
    state.cancellations.lock().await.insert(job.id, token.clone());
    state.scheduler.send(ScheduledJob { job: job.clone(), cancellation: token }).await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "Scheduler is unavailable".into()))?;
    Ok((StatusCode::ACCEPTED, Json(job)))
}

async fn get_job(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<impl IntoResponse, ApiError> {
    match state.repo.get(id).await? {
        Some(job) => Ok(Json(job).into_response()),
        None => Err(ApiError(StatusCode::NOT_FOUND, "Job not found".into()))
    }
}

async fn stop_job(State(state): State<AppState>, Path(id): Path<Uuid>) -> Result<impl IntoResponse, ApiError> {
    let tokens = state.cancellations.lock().await;
    match tokens.get(&id) {
        Some(token) => { token.cancel(); state.repo.set_status(id, JobStatus::Stopping).await?; Ok((StatusCode::ACCEPTED, Json(serde_json::json!({"status":"stopping","job_id":id})))) }
        None => Err(ApiError(StatusCode::NOT_FOUND, "Active job not found".into()))
    }
}

async fn telemetry_ws(ws: WebSocketUpgrade, State(state): State<AppState>, Path(id): Path<Uuid>) -> Response {
    ws.on_upgrade(move |socket| websocket_loop(socket, state.telemetry.subscribe(), id))
}
async fn websocket_loop(mut socket: WebSocket, mut rx: broadcast::Receiver<TelemetryTick>, id: Uuid) {
    loop {
        match rx.recv().await {
            Ok(tick) if tick.job_id == id => {
                let payload = match serde_json::to_string(&tick) { Ok(value) => value, Err(_) => continue };
                if socket.send(Message::Text(payload)).await.is_err() { break; }
            }
            Ok(_) => continue,
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use tracing_subscriber::prelude::*;
    let (log_events, _log_rx) = broadcast::channel(256);
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "trainai_api=info,tower_http=info".into());
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::fmt::layer())
        .with(telemetry_layer::BroadcastLayer::new(log_events))
        .try_init()?;
    let database_url = std::env::var("DATABASE_URL")?;
    let pool = PgPoolOptions::new().max_connections(10).connect(&database_url).await?;
    sqlx::migrate!("../../migrations").run(&pool).await?;
    let repo = PgJobRepository::new(pool);
    let (telemetry, _) = broadcast::channel(512);
    let (scheduler_tx, scheduler_rx) = mpsc::channel(64);
    let checkpoints = Arc::new(LocalDevObjectStore);
    tokio::spawn(scheduler_loop(scheduler_rx, repo.clone(), telemetry.clone(), checkpoints));
    let state = AppState { repo, scheduler: scheduler_tx, telemetry, cancellations: Arc::new(Mutex::new(HashMap::new())) };
    let app = Router::new()
        .route("/jobs", post(create_job))
        .route("/jobs/:id", get(get_job))
        .route("/jobs/:id/stop", post(stop_job))
        .route("/ws/jobs/:id/telemetry", get(telemetry_ws))
        .with_state(state)
        .layer(CorsLayer::permissive())
        .layer(TraceLayer::new_for_http());
    let addr: SocketAddr = "127.0.0.1:8788".parse()?;
    info!(%addr, "TrainAI Rust API listening");
    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(listener, app).await?;
    Ok(())
}
