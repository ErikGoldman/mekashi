use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use local_pipeline::{LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, router};
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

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
async fn a_log_can_be_followed_from_the_request_to_its_raw_file() {
    let page = Page::new().await;
    page.send(b"<b>small</b>".to_vec()).await;
    page.send(vec![b'x'; 300_000]).await;
    let before = page.get("/api/overview").await;
    assert_eq!(before["queues"]["accepted"]["waiting"], 2);
    assert_eq!(before["requests"][0]["is_large"], true);
    assert_eq!(before["requests"][1]["raw_file"], Value::Null);

    page.pipeline.run_one_batch().await.unwrap();
    let after = page.get("/api/overview").await;
    assert_eq!(after["queues"]["accepted"]["succeeded"], 2);
    assert_eq!(after["queues"]["parse"]["waiting"], 1);
    assert_eq!(after["raw_files"][0]["waiting_records"], 2);
    assert_eq!(after["totals"][0]["records"], 2);

    let small = &after["requests"][1];
    let message_id = small["message_id"].as_str().unwrap();
    let request = page.get(&format!("/api/requests/{message_id}")).await;
    assert_eq!(request["body"]["text"], "<b>small</b>");
    let file = small["raw_file"].as_str().unwrap();
    let file = page.get(&format!("/api/raw-files/{file}")).await;
    assert_eq!(
        file["records"][0]["header"]["record_id"],
        small["record_id"]
    );
    assert_eq!(file["records"][0]["body"]["text"], "<b>small</b>");
    assert_eq!(file["records"][1]["body"]["is_cut"], true);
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
