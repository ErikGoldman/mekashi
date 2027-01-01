//! The whole pipeline, used only as people and senders use it: with requests.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use decision_programs::built_programs;
use local_pipeline::{HeardAlarms, LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, router};
use model_gateway::ModelProvider;
use pipeline::parser_sandbox;
use serde_json::{Value, json};
use siem_contracts::QueryRequest;
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::query::run_to_end;
use siem_contracts::testing::accept_old_logs;
use sign_in::PageAddress;
use sign_in::testing::SignedIn;
use tempfile::TempDir;
use tower::ServiceExt;

pub struct World {
    pub pipeline: Arc<LocalPipeline>,
    _folder: TempDir,
    router: Router,
    person: SignedIn,
}

pub struct WorldSettings {
    /// The data is in here, and goes away with the world.
    pub folder: TempDir,
    /// Only a test knows where Cargo put it.
    pub parser_sandbox: PathBuf,
    pub batch_interval: Duration,
    pub wait_for_more: Duration,
    pub model_providers: BTreeMap<String, Arc<dyn ModelProvider>>,
}

impl World {
    pub async fn open(settings: WorldSettings) -> Self {
        let pipeline = LocalPipeline::open(PipelineSettings {
            data: settings.folder.path().join("data"),
            page: PageAddress::new("http://127.0.0.1:4600").expect("it is on this machine"),
            batch_interval: settings.batch_interval,
            wait_for_more: settings.wait_for_more,
            storage_worker: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.venv/bin/storage-worker"),
            programs: built_programs(),
            parser_sandbox: parser_sandbox(settings.parser_sandbox),
            model_providers: settings.model_providers,
        });
        let pipeline = Arc::new(pipeline.await.expect("the pipeline starts"));
        accept_old_logs(&*pipeline.kv).await;
        let applied = pipeline.parser_promoter.apply_settings().await;
        applied.expect("the settings are valid");
        Self {
            person: SignedIn::as_first_person(&pipeline.sign_in, "alex").await,
            router: router(pipeline.clone(), HeardAlarms::default()),
            pipeline,
            _folder: settings.folder,
        }
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.router.clone().oneshot(request).await;
        let response = response.expect("a router always answers");
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await;
        let body = body.expect("the answer is whole");
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    pub async fn get(&self, path: &str) -> Value {
        let request = self.person.ask(Request::get(path)).body(Body::empty());
        let (status, answer) = self.call(request.expect("a valid path")).await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        answer
    }

    pub async fn post(&self, path: &str, body: Value) {
        let request = Request::post(path);
        let request = self
            .person
            .ask(request)
            .header("content-type", "application/json")
            .body(body.to_string().into());
        let (status, answer) = self.call(request.expect("a valid path")).await;
        assert!(status.is_success(), "{path}: {answer}");
    }

    /// Returns the ID of the record.
    pub async fn send(&self, source_id: &str, body: String) -> String {
        let request = Request::post(format!("/v1/logs/{source_id}"))
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .body(body.into());
        let (status, answer) = self.call(request.expect("a valid path")).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        let record_id = answer["record_id"].as_str();
        record_id
            .expect("an acknowledgement names the record")
            .to_owned()
    }

    pub async fn finish(&self) {
        while self.pipeline.step().await.expect("a stage can run") > 0 {}
    }

    pub async fn query(&self, sql: &str) -> Vec<Vec<Value>> {
        let request = json!({
            "context": {
                "request_id": "r1",
                "trace_id": "00000000000000000000000000000001",
                "stage": "console",
            },
            "sql": sql,
            "max_cost_microusd": 0,
        });
        let request: QueryRequest = serde_json::from_value(request).expect("it is valid");
        let engine = &self.pipeline.query_engine;
        let query_id = run_to_end(&**engine, &request).await;
        let query_id = query_id.expect("the query works");
        let mut rows = Vec::new();
        let mut page = None;
        loop {
            let read = engine.results(&query_id, page.as_deref()).await;
            let read = read.expect("the result is there");
            rows.extend(read.rows);
            page = read.next_page.map(|page| page.to_string());
            if page.is_none() {
                return rows;
            }
        }
    }
}
