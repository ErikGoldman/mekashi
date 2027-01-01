use std::convert::Infallible;
use std::io::Write;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use flate2::{Compression, write::GzEncoder};
use futures::{StreamExt, stream};
use ingest::{MAX_BODY_BYTES, router};
use serde_json::Value;
use siem_contracts::ErrorKind;
use siem_contracts::testing::FaultTiming;
use tower::ServiceExt;

use crate::pipeline::{CREDENTIAL, Pipeline, UPLOAD_MEMORY};

fn gzip(body: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

fn post_gzip(body: Vec<u8>) -> axum::http::Result<Request<Body>> {
    post("syslog", CREDENTIAL)
        .header("content-encoding", "gzip")
        .body(body.into())
}

struct Answer {
    status: StatusCode,
    retry_after: Option<String>,
    json: Value,
}

fn post(source_id: &str, credential: &str) -> axum::http::request::Builder {
    Request::post(format!("/v1/logs/{source_id}"))
        .header("authorization", format!("Bearer {credential}"))
}

async fn send(pipeline: &Pipeline, request: Request<Body>) -> Answer {
    let response = router(pipeline.endpoint.clone())
        .oneshot(request)
        .await
        .unwrap();
    let retry_after = response.headers().get("retry-after");
    Answer {
        status: response.status(),
        retry_after: retry_after.map(|value| value.to_str().unwrap().to_owned()),
        json: serde_json::from_slice(&to_bytes(response.into_body(), 10_000).await.unwrap())
            .unwrap(),
    }
}

async fn status(pipeline: &Pipeline, request: Request<Body>) -> StatusCode {
    let status = send(pipeline, request).await.status;
    if status != StatusCode::ACCEPTED {
        assert_eq!(pipeline.accepted.waiting(), 0, "{status} stored a record");
    }
    status
}

#[tokio::test]
async fn an_accepted_body_reaches_a_raw_object_unchanged() {
    let pipeline = Pipeline::new().await;
    let body = [0, 159, 146, 150, b'\n'];
    let answer = send(
        &pipeline,
        post("syslog", CREDENTIAL)
            .body(Body::from(body.to_vec()))
            .unwrap(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::ACCEPTED);

    pipeline.run_batcher(10).await;
    let found = pipeline.announced_records().await;
    assert_eq!(found[0].body, body);
    assert_eq!(answer.json["record_id"], found[0].record_id);
}

#[tokio::test]
async fn requests_that_cannot_be_accepted_store_nothing() {
    let pipeline = Pipeline::new().await;
    let pipeline = &pipeline;
    let body = || Body::from("log");
    for (request, expected) in [
        (
            post("syslog", "wrong").body(body()),
            StatusCode::UNAUTHORIZED,
        ),
        (post("syslog", "").body(body()), StatusCode::UNAUTHORIZED),
        (
            post("unknown", CREDENTIAL).body(body()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            post("NOT%20VALID", CREDENTIAL).body(body()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            Request::post("/v1/logs/syslog").body(body()),
            StatusCode::UNAUTHORIZED,
        ),
        (
            post("retired", CREDENTIAL).body(body()),
            StatusCode::FORBIDDEN,
        ),
        (
            post("syslog", CREDENTIAL).body(Body::empty()),
            StatusCode::BAD_REQUEST,
        ),
        (
            post("syslog", CREDENTIAL)
                .header("content-encoding", "br")
                .body(body()),
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
        ),
        (
            post_gzip(b"this is not gzip".to_vec()),
            StatusCode::BAD_REQUEST,
        ),
        (
            post_gzip(gzip(b"cut off")[..15].to_vec()),
            StatusCode::BAD_REQUEST,
        ),
        (
            post_gzip(gzip(&vec![0; MAX_BODY_BYTES + 1])),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        (
            post("syslog", CREDENTIAL).body(Body::from(vec![0; MAX_BODY_BYTES + 1])),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        assert_eq!(status(pipeline, request.unwrap()).await, expected);
    }
}

#[tokio::test]
async fn the_largest_body_is_accepted() {
    let pipeline = Pipeline::new().await;
    let request = post("syslog", CREDENTIAL)
        .body(Body::from(vec![7; MAX_BODY_BYTES]))
        .unwrap();
    assert_eq!(status(&pipeline, request).await, StatusCode::ACCEPTED);
    pipeline.run_batcher(10).await;
    assert_eq!(
        pipeline.announced_records().await[0].body.len(),
        MAX_BODY_BYTES
    );
}

/// One sender stops in the middle of a body. What it holds is free again once it is gone.
#[tokio::test]
async fn a_body_without_room_is_refused_for_now() {
    let pipeline = Pipeline::new().await;
    let half = vec![7; UPLOAD_MEMORY / 2 + 1];
    let begun = stream::iter([Ok::<_, Infallible>(half.clone())]).chain(stream::pending());
    let begun = post("syslog", CREDENTIAL).body(Body::from_stream(begun));
    let mut begun = Box::pin(send(&pipeline, begun.unwrap()));
    for _ in 0..10 {
        assert!(futures::poll!(&mut begun).is_pending());
    }

    let plain = || post("syslog", CREDENTIAL).body(half.clone().into());
    let compressed = || post_gzip(gzip(&half));
    for request in [plain(), compressed()] {
        let answer = send(&pipeline, request.unwrap()).await;
        assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.retry_after.as_deref(), Some("5"));
    }
    drop(begun);
    for request in [plain(), compressed()] {
        let status = status(&pipeline, request.unwrap()).await;
        assert_eq!(status, StatusCode::ACCEPTED);
    }
}

#[tokio::test]
async fn a_failed_write_is_never_acknowledged() {
    let pipeline = Pipeline::new().await;
    pipeline
        .accepted
        .faults
        .fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    let answer = send(
        &pipeline,
        post("syslog", CREDENTIAL).body("log".into()).unwrap(),
    )
    .await;
    assert_eq!(answer.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(answer.retry_after.as_deref(), Some("5"));
}

#[tokio::test]
async fn an_idempotency_key_names_one_body() {
    let pipeline = Pipeline::new().await;
    let mut ids = Vec::new();
    for (key, body) in [("a", "x"), ("a", "x"), ("a", "y"), ("b", "x")] {
        let request = post("syslog", CREDENTIAL)
            .header("idempotency-key", key)
            .body(body.into())
            .unwrap();
        ids.push(send(&pipeline, request).await.json["record_id"].clone());
    }
    assert_eq!(ids[0], ids[1]);
    assert_ne!(ids[0], ids[2]);
    assert_ne!(ids[0], ids[3]);
}

#[tokio::test]
async fn requests_without_a_key_are_separate_records() {
    let pipeline = Pipeline::new().await;
    let request = || post("syslog", CREDENTIAL).body("log".into()).unwrap();
    let first = send(&pipeline, request()).await.json;
    let second = send(&pipeline, request()).await.json;
    assert_ne!(first["record_id"], second["record_id"]);
}

#[tokio::test]
async fn a_gzip_body_is_stored_decompressed() {
    let pipeline = Pipeline::new().await;
    let two_members = [gzip(b"first\n"), gzip(b"second\n")].concat();
    let request = post_gzip(two_members).unwrap();
    assert_eq!(status(&pipeline, request).await, StatusCode::ACCEPTED);
    pipeline.run_batcher(10).await;
    assert_eq!(
        pipeline.announced_records().await[0].body,
        b"first\nsecond\n"
    );
}
