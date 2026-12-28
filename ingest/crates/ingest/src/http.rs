use std::sync::Arc;

use axum::body::{Body, to_bytes};
use axum::extract::{Path, State};
use axum::http::header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, RETRY_AFTER};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::json;
use siem_contracts::NonEmptyText;

use crate::content_encoding;
use crate::endpoint::{Endpoint, MAX_BODY_BYTES, Rejection, Submission};

const RETRY_AFTER_SECONDS: &str = "5";

/// `POST /v1/logs/{source_id}` with `Authorization: Bearer <credential>`, and optionally an
/// `Idempotency-Key`.
pub fn router(endpoint: Arc<Endpoint>) -> Router {
    Router::new()
        .route("/v1/logs/{source_id}", post(receive))
        .with_state(endpoint)
}

async fn receive(
    State(endpoint): State<Arc<Endpoint>>,
    Path(source_id): Path<String>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let credential = text(&headers, AUTHORIZATION.as_str())
        .and_then(|value| value.strip_prefix("Bearer "))
        .unwrap_or_default();
    let source_id = match endpoint.authenticate(&source_id, credential).await {
        Ok(source_id) => source_id,
        Err(rejection) => return rejection.into_response(),
    };
    let Ok(body) = to_bytes(body, MAX_BODY_BYTES).await else {
        return Rejection::BodyTooLarge.into_response();
    };
    let encoding = headers
        .get(CONTENT_ENCODING)
        .map(|value| value.to_str().unwrap_or("unreadable"));
    let body = match content_encoding::decode(encoding, body.into()) {
        Ok(body) => body,
        Err(rejection) => return rejection.into_response(),
    };
    let submission = Submission {
        content_type: content_type(&headers),
        idempotency_key: text(&headers, "idempotency-key").map(str::to_owned),
        body,
    };
    match endpoint.accept(source_id, submission).await {
        Ok(record_id) => (
            StatusCode::ACCEPTED,
            Json(json!({ "record_id": record_id })),
        )
            .into_response(),
        Err(rejection) => rejection.into_response(),
    }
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
            Rejection::EmptyBody => StatusCode::BAD_REQUEST,
            Rejection::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Rejection::UnsupportedEncoding => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            Rejection::DamagedEncoding => StatusCode::BAD_REQUEST,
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
