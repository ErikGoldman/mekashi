//! Runs the scenarios in `contracts/suite`. The README there describes the format.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::{FaultTiming, ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue, MemorySecrets};
use crate::interfaces::{
    BlobStore, Clock, Disposition, GroupCounts, Handler, Kv, KvKey, Message, Queue, RunningCounts,
    Secrets,
};
use crate::{BlobPath, ErrorKind, Result, Timestamp};

pub const ADAPTER_SCENARIOS: &str = include_str!("../../../../suite/adapters.json");
const MAX_BATCH: usize = 10;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Scenario {
    name: String,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    op: String,
    args: Value,
    #[serde(default, deserialize_with = "present")]
    returns: Option<Value>,
    fails: Option<ErrorKind>,
    save_as: Option<String>,
}

/// Keeps `"returns": null` apart from a step without `returns`.
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

/// The operations of one freshly created target.
#[async_trait]
pub trait Operations: Send + Sync {
    /// Panics if the operation is unknown or its arguments are malformed.
    async fn call(&self, op: &str, args: Value) -> Result<Value>;
}

/// Runs every scenario on its own target. Panics with all failures at the end.
pub async fn run_scenarios<O: Operations>(scenarios: &str, new_target: impl Fn() -> O) {
    let scenarios: Vec<Scenario> = serde_json::from_str(scenarios).expect("a valid suite");
    let mut failures = Vec::new();
    for scenario in &scenarios {
        if let Err(failure) = run_scenario(scenario, &new_target()).await {
            failures.push(format!("{}\n  {failure}", scenario.name));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

async fn run_scenario(
    scenario: &Scenario,
    target: &impl Operations,
) -> std::result::Result<(), String> {
    let mut saved = HashMap::new();
    for (index, step) in scenario.steps.iter().enumerate() {
        let result = target.call(&step.op, substitute(&step.args, &saved)).await;
        let as_expected = match (&result, step.fails, &step.returns) {
            (Err(error), Some(kind), _) => error.kind == kind,
            (Ok(value), None, Some(expected)) => *value == substitute(expected, &saved),
            (Ok(_), None, None) => true,
            _ => false,
        };
        if !as_expected {
            return Err(format!("step {} ({}): got {result:?}", index + 1, step.op));
        }
        if let (Some(name), Ok(value)) = (&step.save_as, result) {
            saved.insert(format!("${name}"), value);
        }
    }
    Ok(())
}

fn substitute(value: &Value, saved: &HashMap<String, Value>) -> Value {
    match value {
        Value::String(text) => saved.get(text).unwrap_or(value).clone(),
        Value::Array(items) => items.iter().map(|item| substitute(item, saved)).collect(),
        Value::Object(fields) => fields
            .iter()
            .map(|(name, field)| (name.clone(), substitute(field, saved)))
            .collect(),
        _ => value.clone(),
    }
}

/// Reads one argument of a step.
pub fn arg<T: DeserializeOwned>(args: &Value, name: &str) -> T {
    serde_json::from_value(args[name].clone())
        .unwrap_or_else(|error| panic!("argument {name} of {args}: {error}"))
}

/// What the adapter scenarios need beyond the interfaces.
#[async_trait]
pub trait AdapterControls: Send + Sync {
    fn advance_clock(&self, milliseconds: i64);
    async fn put_secret(&self, name: &str, value: &str);
    fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming);
    fn duplicate_next_message(&self);
    fn reverse_next_batch(&self);
    async fn deliver_batch(&self, handler: &dyn Handler, max_batch: usize) -> Result<()>;
    async fn dead_letter_bodies(&self) -> Vec<String>;
}

/// One implementation of the adapter interfaces, ready for `adapters.json`.
pub struct AdapterTarget {
    pub blobs: Arc<dyn BlobStore>,
    pub queue: Arc<dyn Queue>,
    pub kv: Arc<dyn Kv>,
    pub counts: Arc<dyn RunningCounts>,
    pub secrets: Arc<dyn Secrets>,
    pub clock: Arc<dyn Clock>,
    pub controls: Arc<dyn AdapterControls>,
}

#[async_trait]
impl Operations for AdapterTarget {
    async fn call(&self, op: &str, args: Value) -> Result<Value> {
        match op.split_once('.').expect("an op like kv.get") {
            ("blob", _) => self.call_blob(op, &args).await,
            ("queue", _) => self.call_queue(op, &args).await,
            ("kv", _) => self.call_kv(op, &args).await,
            ("counts", "add") => self.add_counts(&args).await,
            _ => self.call_environment(op, &args).await,
        }
    }
}

impl AdapterTarget {
    async fn call_blob(&self, op: &str, args: &Value) -> Result<Value> {
        let path = || arg::<BlobPath>(args, "path");
        match op {
            "blob.put_new" => {
                let data = latin1_bytes(&arg::<String>(args, "data"));
                self.blobs.put_new(&path(), &data).await?;
                Ok(Value::Null)
            }
            "blob.get" => Ok(latin1_text(&self.blobs.get(&path()).await?)),
            "blob.get_range" => {
                let (offset, length) = (arg(args, "offset"), arg(args, "length"));
                let data = self.blobs.get_range(&path(), offset, length).await?;
                Ok(latin1_text(&data))
            }
            "blob.list" => {
                let prefix: String = arg(args, "prefix");
                let mut paths = Vec::new();
                let mut page = None;
                loop {
                    let next = self
                        .blobs
                        .list(&prefix, page.as_deref(), arg(args, "limit"))
                        .await?;
                    paths.extend(next.paths);
                    page = next.next_page;
                    if page.is_none() {
                        return Ok(json!(paths));
                    }
                }
            }
            "blob.delete" => {
                self.blobs.delete(&path()).await?;
                Ok(Value::Null)
            }
            _ => panic!("unknown operation {op}"),
        }
    }

    async fn call_queue(&self, op: &str, args: &Value) -> Result<Value> {
        match op {
            "queue.send" => {
                self.queue.send(&repeated(args, "body")).await?;
                Ok(Value::Null)
            }
            "queue.send_batch" => {
                let bodies: Vec<String> = arg(args, "bodies");
                let failures = self.queue.send_batch(&bodies).await?;
                Ok(failures
                    .iter()
                    .map(|failure| json!([failure.index, failure.error.kind]))
                    .collect())
            }
            "queue.duplicate_next" => {
                self.controls.duplicate_next_message();
                Ok(Value::Null)
            }
            "queue.reverse_next" => {
                self.controls.reverse_next_batch();
                Ok(Value::Null)
            }
            "queue.deliver" => {
                let handler = ScriptedHandler::new(arg(args, "outcomes"));
                self.controls.deliver_batch(&handler, MAX_BATCH).await?;
                Ok(handler.deliveries())
            }
            "queue.dead_letters" => Ok(json!(self.controls.dead_letter_bodies().await)),
            _ => panic!("unknown operation {op}"),
        }
    }

    async fn call_kv(&self, op: &str, args: &Value) -> Result<Value> {
        let key = || KvKey {
            partition: arg(args, "partition"),
            sort: arg(args, "sort"),
        };
        let expires_at = || arg::<Option<Timestamp>>(args, "expires_at");
        match op {
            "kv.get" => {
                let record = self.kv.get(&key()).await?;
                Ok(json!([record.value, record.version]))
            }
            "kv.put_if_absent" => {
                let value = repeated(args, "value");
                let version = self
                    .kv
                    .put_if_absent(&key(), &value, expires_at().as_ref())
                    .await?;
                Ok(json!(version))
            }
            "kv.compare_and_set" => {
                let expected: String = arg(args, "expected_version");
                let value: String = arg(args, "value");
                let version = self
                    .kv
                    .compare_and_set(&key(), &expected, &value, expires_at().as_ref())
                    .await?;
                Ok(json!(version))
            }
            "kv.query" => {
                let (partition, prefix): (String, String) =
                    (arg(args, "partition"), arg(args, "sort_prefix"));
                let mut found = Vec::new();
                let mut page = None;
                loop {
                    let next = self
                        .kv
                        .query(&partition, &prefix, page.as_deref(), arg(args, "limit"))
                        .await?;
                    found.extend(
                        next.records
                            .iter()
                            .map(|record| json!([record.key.sort, record.value])),
                    );
                    page = next.next_page;
                    if page.is_none() {
                        return Ok(Value::Array(found));
                    }
                }
            }
            "kv.batch_get" => {
                let keys: Vec<KvKey> = arg::<Vec<(String, String)>>(args, "keys")
                    .into_iter()
                    .map(|(partition, sort)| KvKey { partition, sort })
                    .collect();
                let records = self.kv.batch_get(&keys).await?;
                Ok(records
                    .into_iter()
                    .map(|record| record.map(|record| record.value))
                    .collect())
            }
            _ => panic!("unknown operation {op}"),
        }
    }

    async fn add_counts(&self, args: &Value) -> Result<Value> {
        let group = KvKey {
            partition: arg(args, "partition"),
            sort: arg(args, "sort"),
        };
        let [counting, completing, reports] = arg(args, "more");
        let more = GroupCounts {
            counting,
            completing,
            reports,
        };
        let keep_until: Timestamp = arg(args, "keep_until");
        let counts = self.counts.add(&group, more, &keep_until).await?;
        Ok(json!([counts.counting, counts.completing, counts.reports]))
    }

    async fn call_environment(&self, op: &str, args: &Value) -> Result<Value> {
        match op {
            "secrets.get" => Ok(json!(self.secrets.get(&arg::<String>(args, "name")).await?)),
            "secrets.given" => {
                let (name, value): (String, String) = (arg(args, "name"), arg(args, "value"));
                self.controls.put_secret(&name, &value).await;
                Ok(Value::Null)
            }
            "clock.now" => Ok(json!(self.clock.now())),
            "clock.advance" => {
                self.controls.advance_clock(arg(args, "ms"));
                Ok(Value::Null)
            }
            "faults.fail_next" => {
                let operation: String = arg(args, "operation");
                self.controls
                    .fail_next(&operation, arg(args, "kind"), arg(args, "timing"));
                Ok(Value::Null)
            }
            _ => panic!("unknown operation {op}"),
        }
    }
}

fn repeated(args: &Value, name: &str) -> String {
    let times = arg::<Option<usize>>(args, "repeat").unwrap_or(1);
    arg::<String>(args, name).repeat(times)
}

fn latin1_bytes(text: &str) -> Vec<u8> {
    text.chars()
        .map(|character| u8::try_from(character).expect("one byte per character"))
        .collect()
}

fn latin1_text(bytes: &[u8]) -> Value {
    Value::String(bytes.iter().map(|byte| char::from(*byte)).collect())
}

/// Disposes of each message as its body says, and records what it saw.
struct ScriptedHandler {
    outcomes: HashMap<String, String>,
    seen: Mutex<Vec<Value>>,
}

impl ScriptedHandler {
    fn new(outcomes: HashMap<String, String>) -> Self {
        Self {
            outcomes,
            seen: Mutex::default(),
        }
    }

    fn deliveries(&self) -> Value {
        Value::Array(self.seen.lock().unwrap().clone())
    }
}

#[async_trait]
impl Handler for ScriptedHandler {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            self.seen
                .lock()
                .unwrap()
                .push(json!([message.body, message.attempt]));
            let id = message.message_id.clone();
            match self.outcomes.get(&message.body).map(String::as_str) {
                None => disposition.succeeded.push(id),
                Some("retry") => disposition.retry.push(id),
                Some("dead_letter") => disposition.dead_letter.push(id),
                Some("unlisted") => {}
                Some(other) => panic!("unknown outcome {other}"),
            }
        }
        disposition
    }
}

struct MemoryControls {
    blobs: Arc<MemoryBlobStore>,
    queue: Arc<MemoryQueue>,
    kv: Arc<MemoryKv>,
    secrets: Arc<MemorySecrets>,
    clock: Arc<ManualClock>,
}

/// The in-memory fakes as a target for the adapter scenarios.
pub fn memory_target() -> AdapterTarget {
    let start = Timestamp::try_from("2026-01-01T00:00:00.000Z").expect("a valid time");
    let clock = Arc::new(ManualClock::starting_at(&start));
    let controls = Arc::new(MemoryControls {
        blobs: Arc::default(),
        queue: Arc::default(),
        kv: Arc::new(MemoryKv::new(clock.clone())),
        secrets: Arc::default(),
        clock,
    });
    AdapterTarget {
        blobs: controls.blobs.clone(),
        queue: controls.queue.clone(),
        kv: controls.kv.clone(),
        counts: controls.kv.clone(),
        secrets: controls.secrets.clone(),
        clock: controls.clock.clone(),
        controls,
    }
}

#[async_trait]
impl AdapterControls for MemoryControls {
    fn advance_clock(&self, milliseconds: i64) {
        self.clock.advance_ms(milliseconds);
    }

    async fn put_secret(&self, name: &str, value: &str) {
        self.secrets.insert(name, value);
    }

    fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming) {
        let faults = match operation.split_once('.').expect("an op like kv.get").0 {
            "blob" => &self.blobs.faults,
            "queue" => &self.queue.faults,
            "kv" | "counts" => &self.kv.faults,
            "secrets" => &self.secrets.faults,
            _ => panic!("cannot inject a fault into {operation}"),
        };
        faults.fail_next(operation, kind, timing);
    }

    fn duplicate_next_message(&self) {
        self.queue.duplicate_next();
    }

    fn reverse_next_batch(&self) {
        self.queue.reverse_next();
    }

    async fn deliver_batch(&self, handler: &dyn Handler, max_batch: usize) -> Result<()> {
        self.queue.deliver(handler, max_batch).await
    }

    async fn dead_letter_bodies(&self) -> Vec<String> {
        self.queue
            .dead_letters()
            .into_iter()
            .map(|message| message.body)
            .collect()
    }
}
