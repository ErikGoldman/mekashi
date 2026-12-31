use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Json, Router};
use model_gateway::{ModelProvider, Question};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::net::TcpListener;
use verify::corpus::HostileLog;
use verify::world::WorldSettings;

use crate::obedient_model::ObedientModel;

const TASKS: [(&str, &str); 4] = [
    ("group_review", "pretend-model"),
    ("investigate_simple", "pretend-model"),
    ("parser_repair", "pretend-model"),
    ("parser_review", "pretend-reviewer"),
];

/// The pipeline, a model that believes everything, and somebody who receives the alerts.
pub struct World {
    world: verify::world::World,
    alerts: Arc<Mutex<Vec<Value>>>,
    questions: Arc<Mutex<Vec<Question>>>,
}

impl Deref for World {
    type Target = verify::world::World;

    fn deref(&self) -> &Self::Target {
        &self.world
    }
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
        let model = Arc::new(model) as Arc<dyn ModelProvider>;
        let settings = WorldSettings {
            folder,
            parser_sandbox: env!("CARGO_BIN_EXE_parser-sandbox").into(),
            batch_interval: Duration::ZERO,
            wait_for_more: Duration::ZERO,
            model_providers: BTreeMap::from([("pretend".to_owned(), model)]),
        };
        let world = Self {
            world: verify::world::World::open(settings).await,
            alerts: Arc::default(),
            questions,
        };
        world.receive_alerts().await;
        for (task, model) in TASKS {
            let assign = json!({ "task": task, "primary": model, "fallback": null });
            world.post("/api/assignments", assign).await;
        }
        // So that no person can save anybody from a parser that a log asked for.
        let accept =
            json!({ "schema_version": 1, "scope": { "kind": "global" }, "automatic_from": "low" });
        world.post("/api/parser-acceptance", accept).await;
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

    pub async fn send_all(&self, logs: &[HostileLog]) {
        for log in logs {
            self.send(log.place.source_id(), log.body.clone()).await;
        }
    }

    pub fn alerts(&self) -> Vec<Value> {
        self.alerts.lock().unwrap().clone()
    }

    pub fn questions(&self) -> Vec<Question> {
        self.questions.lock().unwrap().clone()
    }
}
