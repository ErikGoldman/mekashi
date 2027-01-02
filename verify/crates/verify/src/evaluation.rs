//! What all evaluations of AI models share: the model, what it may cost, and the pipeline that asks it.

mod claude_code;
mod metered;

use std::collections::BTreeMap;
use std::env;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use local_pipeline::model_providers;
use model_gateway::ModelProvider;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::world::{World, WorldSettings};
use claude_code::ClaudeCode;
pub use metered::{Budget, Metered, answer_to_test_question};

/// Models from the page are of this provider.
const PROVIDER: &str = "anthropic";
/// Pipelines, each with its own programs.
const AT_THE_SAME_TIME: usize = 8;

/// What the page asks for when a person adds a model.
#[derive(Clone, Debug)]
pub struct Model {
    pub id: String,
    api_key: String,
    input_microusd_per_million_tokens: u64,
    output_microusd_per_million_tokens: u64,
}

impl Model {
    /// `id` is one of our own. It never leaves the test, so it needs no key.
    pub fn stand_in(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            api_key: "none".to_owned(),
            input_microusd_per_million_tokens: 0,
            output_microusd_per_million_tokens: 0,
        }
    }

    /// `role` is `EVALUATED`, or the one of a model that works with the evaluated one.
    fn from_environment(role: &str) -> Self {
        Self {
            id: setting(&format!("{role}_MODEL")),
            api_key: match Payer::from_environment() {
                Payer::ApiKey => setting("ANTHROPIC_API_KEY"),
                Payer::Subscription => "none".to_owned(),
            },
            input_microusd_per_million_tokens: microusd(&format!("{role}_INPUT_USD")),
            output_microusd_per_million_tokens: microusd(&format!("{role}_OUTPUT_USD")),
        }
    }

    /// The one that reviews what the evaluated model writes.
    ///
    /// # Panics
    /// If a setting is missing or wrong.
    pub fn reviewer_from_environment() -> Self {
        Self::from_environment("REVIEWER")
    }
}

/// What a person wants to know about a real model, and may spend.
pub struct Evaluation {
    pub model: Model,
    /// How many tasks the model gets at most.
    pub most: usize,
    pub budget: Arc<Budget>,
}

impl Evaluation {
    /// # Panics
    /// If a setting is missing or wrong.
    pub fn from_environment(most: &str) -> Self {
        Self {
            model: Model::from_environment("EVALUATED"),
            most: setting(most).parse().expect("it is a whole number"),
            budget: Arc::new(Budget::new(microusd("LIMIT_USD"))),
        }
    }

    pub fn provider(&self) -> Arc<dyn ModelProvider> {
        let provider: Arc<dyn ModelProvider> = match Payer::from_environment() {
            Payer::ApiKey => model_providers()[PROVIDER].clone(),
            Payer::Subscription => Arc::new(ClaudeCode),
        };
        Arc::new(Metered {
            provider,
            budget: self.budget.clone(),
        })
    }
}

enum Payer {
    ApiKey,
    /// The one of the person who runs the evaluation.
    Subscription,
}

impl Payer {
    fn from_environment() -> Self {
        match env::var("PAID_BY").as_deref() {
            Err(_) | Ok("api_key") => Self::ApiKey,
            Ok("subscription") => Self::Subscription,
            Ok(other) => panic!("PAID_BY is {other}, and not api_key or subscription"),
        }
    }
}

fn setting(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} is not set"))
}

fn microusd(name: &str) -> u64 {
    let usd: f64 = setting(name).parse().expect("prices are numbers");
    (usd * 1e6).round() as u64
}

/// A pipeline in which `model` has these tasks and no others. `provider` answers for it.
pub async fn world_with_model(
    parser_sandbox: &str,
    tasks: &[&str],
    model: &Model,
    provider: Arc<dyn ModelProvider>,
) -> World {
    let world = World::open(WorldSettings {
        folder: TempDir::new().expect("a folder for the data"),
        parser_sandbox: parser_sandbox.into(),
        batch_interval: Duration::ZERO,
        wait_for_more: Duration::ZERO,
        model_providers: BTreeMap::from([(PROVIDER.to_owned(), provider)]),
    })
    .await;
    assign_model(&world, "evaluated", model, tasks).await;
    world
}

/// The page calls the model `name`.
pub async fn assign_model(world: &World, name: &str, model: &Model, tasks: &[&str]) {
    let new = json!({
        "name": name,
        "model_id": model.id,
        "api_key": model.api_key,
        "input_microusd_per_million_tokens": model.input_microusd_per_million_tokens,
        "output_microusd_per_million_tokens": model.output_microusd_per_million_tokens,
        "context_limit_tokens": 200_000,
    });
    world.post("/api/models", new).await;
    let permissions = json!({ "enabled": true, "may_receive_log_content": true });
    let path = format!("/api/models/{name}/permissions");
    world.post(&path, permissions).await;
    for task in tasks {
        let assignment = json!({ "task": task, "primary": name, "fallback": null });
        world.post("/api/assignments", assignment).await;
    }
}

/// At most `count` of them, from all parts of the list.
pub fn spread<T>(all: Vec<T>, count: usize) -> Vec<T> {
    let every = all.len().div_ceil(count);
    all.into_iter().step_by(every).collect()
}

/// Grades several at the same time.
pub async fn grade_all<T, G: Send + 'static, F>(tasks: Vec<T>, grade: impl Fn(T) -> F) -> Vec<G>
where
    F: Future<Output = G> + Send + 'static,
{
    let limit = Arc::new(Semaphore::new(AT_THE_SAME_TIME));
    let mut trials = JoinSet::new();
    for task in tasks {
        let (limit, graded) = (limit.clone(), grade(task));
        trials.spawn(async move {
            let _permit = limit.acquire().await.expect("nobody closes it");
            graded.await
        });
    }
    trials.join_all().await
}

/// Scores of many days show whether a new prompt or model is better.
pub fn append_scores(file: &str, scores: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../evaluations")
        .join(file);
    let file = OpenOptions::new().create(true).append(true).open(&path);
    let mut file = file.unwrap_or_else(|error| panic!("{}: {error}", path.display()));
    writeln!(file, "{scores}").expect("the scores can be written");
}
