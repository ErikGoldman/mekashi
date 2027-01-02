use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::StreamExt;
use serde_json::json;
use siem_contracts::{Id, NonEmptyText};

use crate::content_encoding;
use crate::endpoint::{Endpoint, MAX_BODY_BYTES, Rejection, Submission};
use crate::upload_memory::Reserved;

const RETRY_AFTER_SECONDS: &str = "5";

/// Asks nothing of anybody else. During an outage of AWS, a load balancer would otherwise replace every process.
pub const IS_RUNNING: &str = "/healthz";

/// `POST /v1/logs/{source_id}` with `Authorization: Bearer <credential>`, and optionally an
/// `Idempotency-Key`.
pub fn router(endpoint: Arc<Endpoint>) -> Router {
    Router::new()
        .route("/v1/logs/{source_id}", post(receive))
        .with_state(endpoint)
        .route(IS_RUNNING, get(|| async {}))
}

async fn receive(
    State(endpoint): State<Arc<Endpoint>>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    match store(&endpoint, &source_id, &headers, body).await {
        Ok(record_id) => (
            StatusCode::ACCEPTED,
            Json(json!({ "record_id": record_id })),
        )
            .into_response(),
        Err(rejection) => rejection.into_response(),
    }
}

async fn store(
    endpoint: &Endpoint,
    source_id: &str,
    headers: &HeaderMap,
    body: Body,
) -> Result<Id, Rejection> {
    let credential = text(headers, AUTHORIZATION.as_str())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    let source_id = endpoint.authenticate(source_id, credential).await?;
    let mut memory = endpoint.memory.reserve_nothing();
    let body = read(body, &mut memory).await?;
    let encoding = headers
        .get(CONTENT_ENCODING)
        .map(|value| value.to_str().unwrap_or("unreadable"));
    let body = content_encoding::decode(encoding, body, &mut memory)?;
    let submission = Submission {
        content_type: content_type(headers),
        idempotency_key: text(headers, "idempotency-key").map(str::to_owned),
        body,
    };
    endpoint.accept(source_id, submission).await
}

async fn read(body: Body, memory: &mut Reserved) -> Result<Vec<u8>, Rejection> {
    let mut chunks = body.into_data_stream();
    let mut bytes = Vec::new();
    while let Some(chunk) = chunks.next().await {
        let chunk = chunk.map_err(|_| Rejection::Interrupted)?;
        if bytes.len() + chunk.len() > MAX_BODY_BYTES {
            return Err(Rejection::BodyTooLarge);
        }
        memory.grow(chunk.len())?;
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

fn text<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name)?.to_str().ok()
}

fn content_type(headers: &HeaderMap) -> NonEmptyText {
    text(headers, CONTENT_TYPE.as_str())
        .and_then(|value| NonEmptyText::try_from(value).ok())
        .unwrap_or_else(|| {
            NonEmptyText::try_from("application/octet-stream").expect("it is not empty")
        })
}

fn problem(status: StatusCode, message: &str) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

impl IntoResponse for Rejection {
    fn into_response(self) -> Response {
        let status = match &self {
            Rejection::Unauthorized => StatusCode::UNAUTHORIZED,
            Rejection::Disabled => StatusCode::FORBIDDEN,
            Rejection::EmptyBody | Rejection::Interrupted => StatusCode::BAD_REQUEST,
            Rejection::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Rejection::UnsupportedEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Rejection::DamagedEncoding => StatusCode::BAD_REQUEST,
            Rejection::Busy => StatusCode::SERVICE_UNAVAILABLE,
            Rejection::NotStored(error) => {
                tracing::error!(%error, "a request could not be stored");
                StatusCode::SERVICE_UNAVAILABLE
            }
        };
        let mut response = problem(status, &self.to_string());
        if status == StatusCode::SERVICE_UNAVAILABLE {
            let seconds = RETRY_AFTER_SECONDS.parse().expect("digits");
            response.headers_mut().insert(RETRY_AFTER, seconds);
        }
        response
    }
}
