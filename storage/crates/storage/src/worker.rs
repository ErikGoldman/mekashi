use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use siem_contracts::decisions::FileFacts;
use siem_contracts::{Entity, ErrorKind, InterfaceError, QueryPage, Result, SnapshotId, TableName};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tokio::time::timeout;

use crate::{Commit, PastCommits, Tables};

#[derive(Clone, Debug)]
pub struct WorkerSettings {
    /// The `storage-worker` program.
    pub program: PathBuf,
    /// Folder of the local catalog and tables.
    pub catalog: PathBuf,
    /// Folder that blob paths start from.
    pub blobs: PathBuf,
    /// For one request. It includes the start of the program.
    pub time_limit: Duration,
}

/// Which events a query sees.
#[derive(Clone, Debug, Default, Serialize)]
pub(crate) struct QueryScope {
    /// None for all events.
    pub about: Option<Entity>,
    /// They have no such event.
    pub skipped_files: Vec<String>,
}

/// A file of events.
#[derive(Debug, Deserialize)]
pub(crate) struct KnownFile {
    pub path: String,
    pub facts: FileFacts,
}

/// How many files became fewer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct MergeReport {
    pub merged: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TableSize {
    pub table: TableName,
    pub files: u64,
    pub bytes: u64,
}

/// How many files came into the value index and left it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
pub struct IndexUpdate {
    pub added: u64,
    pub removed: u64,
}

/// Runs the Python program. It starts at the first request, and again at the next request after it
/// stopped or took too long. Requests wait for each other.
pub struct StorageWorker {
    settings: WorkerSettings,
    /// Empty before the first request, and after a failure.
    running: Mutex<Option<RunningWorker>>,
}

struct RunningWorker {
    /// Killed when it is dropped.
    _process: Child,
    requests: ChildStdin,
    replies: Lines<BufReader<ChildStdout>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Reply {
    Answer(Value),
    Error { kind: ErrorKind, message: String },
}

impl StorageWorker {
    pub fn new(settings: WorkerSettings) -> Self {
        Self {
            settings,
            running: Mutex::default(),
        }
    }

    /// Refuses a statement that is not one `SELECT`.
    pub(crate) async fn query(
        &self,
        sql: &str,
        max_rows: usize,
        scope: &QueryScope,
    ) -> Result<QueryPage> {
        self.ask(&json!({ "operation": "query", "sql": sql, "max_rows": max_rows, "scope": scope }))
            .await
    }

    /// The most that a query can read.
    pub(crate) async fn scanned_bytes(&self, scope: &QueryScope) -> Result<u64> {
        self.ask(&json!({ "operation": "scanned_bytes", "scope": scope }))
            .await
    }

    /// What the value index says about each file of events.
    pub(crate) async fn what_is_known(&self, entity: &Entity) -> Result<Vec<KnownFile>> {
        self.ask(&json!({ "operation": "what_is_known", "entity": entity }))
            .await
    }

    /// Makes one file of many small ones, for some of them. Something must call it again and again.
    pub async fn merge_small_files(&self) -> Result<MergeReport> {
        self.ask(&json!({ "operation": "merge_small_files" })).await
    }

    /// Only of the tables that have rows.
    pub async fn table_sizes(&self) -> Result<Vec<TableSize>> {
        self.ask(&json!({ "operation": "table_sizes" })).await
    }

    /// Adds some of the files that the value index lacks. Something must call it again and again.
    pub async fn update_value_index(&self) -> Result<IndexUpdate> {
        self.ask(&json!({ "operation": "update_value_index" }))
            .await
    }

    async fn ask<T: DeserializeOwned>(&self, request: &Value) -> Result<T> {
        let mut slot = self.running.lock().await;
        // It goes back only after a complete reply. Otherwise a late reply could be taken for the
        // next one.
        let mut worker = match slot.take() {
            Some(worker) => worker,
            None => RunningWorker::start(&self.settings)?,
        };
        let line = timeout(self.settings.time_limit, worker.exchange(request))
            .await
            .map_err(|_| unavailable("it took too long"))??;
        *slot = Some(worker);
        drop(slot);
        match serde_json::from_str(&line).map_err(unavailable)? {
            Reply::Answer(answer) => serde_json::from_value(answer).map_err(unavailable),
            Reply::Error { kind, message } => Err(InterfaceError::new(kind, message)),
        }
    }
}

impl RunningWorker {
    fn start(settings: &WorkerSettings) -> Result<Self> {
        let mut process = Command::new(&settings.program)
            .arg("--catalog")
            .arg(&settings.catalog)
            .arg("--blobs")
            .arg(&settings.blobs)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| unavailable(format!("{}: {error}", settings.program.display())))?;
        Ok(Self {
            requests: process.stdin.take().expect("it is piped"),
            replies: BufReader::new(process.stdout.take().expect("it is piped")).lines(),
            _process: process,
        })
    }

    async fn exchange(&mut self, request: &Value) -> Result<String> {
        let line = format!("{request}\n");
        self.requests
            .write_all(line.as_bytes())
            .await
            .map_err(unavailable)?;
        self.replies
            .next_line()
            .await
            .map_err(unavailable)?
            .ok_or_else(|| unavailable("it stopped"))
    }
}

fn unavailable(reason: impl ToString) -> InterfaceError {
    let message = format!("storage worker: {}", reason.to_string());
    InterfaceError::new(ErrorKind::Retryable, message)
}

#[async_trait]
impl Tables for StorageWorker {
    async fn commits_after(
        &self,
        table: TableName,
        snapshot_id: Option<&SnapshotId>,
    ) -> Result<PastCommits> {
        self.ask(&json!({
            "operation": "commits_after",
            "table": table,
            "snapshot_id": snapshot_id,
        }))
        .await
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let mut request = serde_json::to_value(commit).expect("a commit is valid JSON");
        request["operation"] = json!("commit");
        self.ask(&request).await
    }
}
