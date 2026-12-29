use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use decision_programs::built_programs;
use local_pipeline::{LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, router};
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

const SMALL: &str = "<13>1 2026-01-15T10:00:00Z host app - - - <b>small</b>";

struct Page {
    _folder: TempDir,
    pipeline: Arc<LocalPipeline>,
}

impl Page {
    async fn new() -> Self {
        let folder = TempDir::new().unwrap();
        let settings = PipelineSettings {
            data: folder.path().to_owned(),
            batch_interval: Duration::ZERO,
            storage_worker: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.venv/bin/storage-worker"),
            programs: built_programs(),
        };
        Self {
            pipeline: Arc::new(LocalPipeline::open(settings).await.unwrap()),
            _folder: folder,
        }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = router(self.pipeline.clone())
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    async fn get(&self, path: &str) -> Value {
        let (status, answer) = self
            .call(Request::get(path).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        answer
    }

    async fn send(&self, body: Vec<u8>) {
        let request = Request::post("/v1/logs/syslog")
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .body(body.into())
            .unwrap();
        assert_eq!(self.call(request).await.0, StatusCode::ACCEPTED);
    }
}

#[tokio::test]
async fn a_log_can_be_followed_from_the_request_to_its_events() {
    let page = Page::new().await;
    page.send(SMALL.into()).await;
    page.send(vec![b'x'; 300_000]).await;
    let before = page.get("/api/overview").await;
    assert_eq!(before["queues"]["accepted"]["waiting"], 2);
    assert_eq!(before["requests"][0]["is_large"], true);
    assert_eq!(before["requests"][1]["raw_file"], Value::Null);

    page.pipeline.step().await.unwrap();
    let written = page.get("/api/overview").await;
    assert_eq!(written["queues"]["accepted"]["succeeded"], 2);
    assert_eq!(written["queues"]["parse"]["waiting"], 1);
    assert_eq!(written["raw_files"][0]["event_count"], Value::Null);

    page.pipeline.step().await.unwrap();
    let after = page.get("/api/overview").await;
    assert_eq!(after["queues"]["parse"]["succeeded"], 1);
    assert_eq!(after["event_count"], 1);
    assert_eq!(after["raw_files"][0]["failure_count"], 1);
    assert_eq!(after["totals"][0]["records"], 2);
    assert_eq!(after["totals"][0]["parse_failures"], 1);

    let small = &after["requests"][1];
    let message_id = small["message_id"].as_str().unwrap();
    let request = page.get(&format!("/api/requests/{message_id}")).await;
    assert_eq!(request["body"]["text"], SMALL);
    let file = small["raw_file"].as_str().unwrap();
    let file = page.get(&format!("/api/raw-files/{file}")).await;
    assert_eq!(
        file["records"][0]["header"]["record_id"],
        small["record_id"]
    );
    assert_eq!(file["records"][0]["body"]["text"], SMALL);
    let event = &file["records"][0]["events"][0];
    assert_eq!(event["ocsf"]["message"], "<b>small</b>");
    assert_eq!(file["records"][1]["body"]["is_cut"], true);
    assert_eq!(file["records"][1]["event_count"], 0);
    assert!(file["records"][1]["failure"].is_string());
}

#[tokio::test]
async fn stored_events_can_be_searched_and_counted() {
    let page = Page::new().await;
    for text in ["it's here", "100% other"] {
        let log = format!("<13>1 2026-01-15T10:00:00Z host app - - - {text}");
        page.send(log.into()).await;
    }
    page.send(b"not syslog".into()).await;
    let empty = page.get("/api/trends?bucket=day").await;
    assert_eq!(empty["rows"], json!([]));
    while page.pipeline.step().await.unwrap() > 0 {}

    for (query, found) in [
        ("source_id=&text=", 2),
        ("source_id=syslog&text=IT%27S", 1),
        ("source_id=cloudtrail&text=", 0),
        ("source_id=&text=%27%20OR%201=1", 0),
    ] {
        let events = page.get(&format!("/api/events?{query}")).await;
        assert_eq!(events["rows"].as_array().unwrap().len(), found, "{query}");
    }
    for bucket in ["hour", "day", "month"] {
        let trends = page.get(&format!("/api/trends?bucket={bucket}")).await;
        let counts = &trends["rows"][0].as_array().unwrap()[1..];
        assert_eq!(counts, [json!("syslog"), json!(3), json!(1)], "{bucket}");
    }
}

#[tokio::test]
async fn an_unknown_item_is_not_found() {
    let page = Page::new().await;
    for path in [
        "/api/requests/7",
        "/api/raw-files/raw/syslog/none",
        "/api/raw-files/x",
    ] {
        let request = Request::get(path).body(Body::empty()).unwrap();
        assert_eq!(page.call(request).await.0, StatusCode::NOT_FOUND, "{path}");
    }
}
