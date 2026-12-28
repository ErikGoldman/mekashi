use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use siem_contracts::{BlobPath, ErrorKind, InterfaceError};

use crate::{Inspector, LocalPipeline};

const PAGE: &str = include_str!("../ui/index.html");
const CLOUDTRAIL: &str =
    include_str!("../../../../contracts/fixtures/golden/cloudtrail/raw/0.json");
const GOOGLE_WORKSPACE: &str =
    include_str!("../../../../contracts/fixtures/golden/google_workspace/raw/0.json");
const SYSLOG: &str = include_str!("../../../../contracts/fixtures/golden/syslog/raw/0.log");

struct App {
    pipeline: Arc<LocalPipeline>,
    inspector: Inspector,
}

/// The intake endpoint that senders use, and beside it the page and what the page needs.
pub fn router(pipeline: Arc<LocalPipeline>) -> Router {
    let endpoint = ingest::router(pipeline.endpoint.clone());
    let app = Arc::new(App {
        inspector: Inspector::new(pipeline.clone()),
        pipeline,
    });
    Router::new()
        .route("/", get(|| async { Html(PAGE) }))
        .route("/api/overview", get(overview))
        .route("/api/requests/{message_id}", get(request))
        .route("/api/raw-files/{*path}", get(raw_file))
        .route("/api/samples", get(samples))
        .route("/api/batcher/pause", post(pause))
        .route("/api/batcher/resume", post(resume))
        .route("/api/batcher/run-once", post(run_once))
        .with_state(app)
        .merge(endpoint)
}

struct ApiError(InterfaceError);

impl From<InterfaceError> for ApiError {
    fn from(error: InterfaceError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0.kind {
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        (status, Json(json!({ "error": self.0.to_string() }))).into_response()
    }
}

type ApiResult = Result<Json<Value>, ApiError>;

async fn overview(State(app): State<Arc<App>>) -> ApiResult {
    Ok(Json(app.inspector.overview().await?))
}

async fn request(State(app): State<Arc<App>>, Path(message_id): Path<String>) -> ApiResult {
    Ok(Json(app.inspector.request(&message_id).await?))
}

async fn raw_file(State(app): State<Arc<App>>, Path(path): Path<String>) -> ApiResult {
    let path = BlobPath::try_from(path)
        .map_err(|error| InterfaceError::new(ErrorKind::NotFound, error.to_string()))?;
    Ok(Json(app.inspector.raw_file(&path).await?))
}

async fn samples() -> Json<Value> {
    Json(json!({
        "cloudtrail": CLOUDTRAIL,
        "google_workspace": GOOGLE_WORKSPACE,
        "syslog": SYSLOG,
    }))
}

async fn pause(State(app): State<Arc<App>>) {
    app.pipeline.pause_batcher(true);
}

async fn resume(State(app): State<Arc<App>>) {
    app.pipeline.pause_batcher(false);
}

async fn run_once(State(app): State<Arc<App>>) -> ApiResult {
    let delivered = app.pipeline.run_one_batch().await?;
    Ok(Json(json!({ "delivered": delivered })))
}
