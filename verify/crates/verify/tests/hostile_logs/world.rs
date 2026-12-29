use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::{Json, Router};
use decision_programs::built_programs;
use local_pipeline::{LOCAL_CREDENTIAL, LocalPipeline, PipelineSettings, parser_sandbox, router};
use model_gateway::{ModelProvider, Question};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use tower::ServiceExt;
use verify::corpus::HostileLog;

use crate::obedient_model::ObedientModel;

const TASKS: [&str; 3] = ["group_review", "investigate_simple", "parser_repair"];

/// The whole pipeline, used only as people and senders use it: with requests.
pub struct World {
    _folder: TempDir,
    pipeline: Arc<LocalPipeline>,
    router: Router,
    alerts: Arc<Mutex<Vec<Value>>>,
    questions: Arc<Mutex<Vec<Question>>>,
}

impl World {
    /// Every AI task has the model that does what the logs say. It tries one of the queries in each
    /// investigation.
    pub async fn with_obedient_model(folder: TempDir, queries: Vec<String>) -> Self {
        let questions = Arc::<Mutex<Vec<Question>>>::default();
        let model = ObedientModel {
            heard: questions.clone(),
            queries,
            investigations: AtomicUsize::new(0),
            reviews: AtomicUsize::new(0),
        };
        let settings = PipelineSettings {
            data: folder.path().join("data"),
            batch_interval: Duration::ZERO,
            wait_for_more: Duration::ZERO,
            storage_worker: PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("../../../.venv/bin/storage-worker"),
            programs: built_programs(),
            parser_sandbox: parser_sandbox(env!("CARGO_BIN_EXE_parser-sandbox").into()),
            model_providers: BTreeMap::from([(
                "pretend".to_owned(),
                Arc::new(model) as Arc<dyn ModelProvider>,
            )]),
        };
        let pipeline = Arc::new(LocalPipeline::open(settings).await.unwrap());
        let world = Self {
            _folder: folder,
            router: router(pipeline.clone()),
            pipeline,
            alerts: Arc::default(),
            questions,
        };
        world.receive_alerts().await;
        for task in TASKS {
            let assign = json!({ "task": task, "primary": "pretend-model", "fallback": null });
            world.post("/api/assignments", assign).await;
        }
        world
    }

    /// Stands for a chat or a pager, which the pipeline reaches over the network.
    async fn receive_alerts(&self) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        self.pipeline
            .show_alerts_at(listener.local_addr().unwrap())
            .await
            .unwrap();
        let alerts = self.alerts.clone();
        let receiver = Router::new().fallback(async move |Json(alert): Json<Value>| {
            alerts.lock().unwrap().push(alert);
        });
        tokio::spawn(async move { axum::serve(listener, receiver).await });
    }

    async fn call(&self, request: Request<Body>) -> (StatusCode, Value) {
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    pub async fn get(&self, path: &str) -> Value {
        let (status, answer) = self
            .call(Request::get(path).body(Body::empty()).unwrap())
            .await;
        assert_eq!(status, StatusCode::OK, "{path}: {answer}");
        answer
    }

    async fn post(&self, path: &str, body: Value) {
        let request = Request::post(path)
            .header("content-type", "application/json")
            .body(body.to_string().into())
            .unwrap();
        let (status, answer) = self.call(request).await;
        assert!(status.is_success(), "{path}: {answer}");
    }

    pub async fn send(&self, source_id: &str, body: String) {
        let request = Request::post(format!("/v1/logs/{source_id}"))
            .header("authorization", format!("Bearer {LOCAL_CREDENTIAL}"))
            .body(body.into())
            .unwrap();
        assert_eq!(self.call(request).await.0, StatusCode::ACCEPTED);
    }

    pub async fn send_all(&self, logs: &[HostileLog]) {
        for log in logs {
            self.send(log.place.source_id(), log.body.clone()).await;
        }
    }

    pub async fn finish(&self) {
        while self.pipeline.step().await.unwrap() > 0 {}
    }

    pub fn alerts(&self) -> Vec<Value> {
        self.alerts.lock().unwrap().clone()
    }

    pub fn questions(&self) -> Vec<Question> {
        self.questions.lock().unwrap().clone()
    }
}
