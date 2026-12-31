use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use siem_contracts::{Entity, ErrorKind, InterfaceError, QueryPage, Result};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, Lines};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use crate::iceberg::CopiesOfEvent;
use crate::query_engine::WantedEvents;

#[derive(Clone, Debug)]
pub struct WorkerSettings {
    /// The `storage-worker` program.
    pub program: PathBuf,
    pub place: StoragePlace,
    /// For one request. It includes the start of the program.
    pub time_limit: Duration,
}

/// Where the files of the tables are.
#[derive(Clone, Copy, Debug)]
pub enum StoragePlace {
    /// On this machine.
    Local,
    /// In S3. The program finds the region and the credentials itself.
    Aws,
}

impl StoragePlace {
    fn argument(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Aws => "aws",
        }
    }
}

/// What a query can read of one table.
#[derive(Debug, Serialize)]
pub(crate) struct QueriedTable {
    pub name: &'static str,
    /// The names and the SQL types.
    pub columns: Vec<(String, String)>,
    /// The paths of the files.
    pub files: Vec<String>,
}

/// Runs the Python program, which has DuckDB. It starts at the first request, and again at the next request after it
/// stopped or took too long.
pub(crate) struct Worker {
    settings: WorkerSettings,
    /// Empty before the first request, and after a failure.
    running: Option<RunningWorker>,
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

impl Worker {
    pub fn new(settings: WorkerSettings) -> Self {
        Self {
            settings,
            running: None,
        }
    }

    /// Refuses a statement that is not one `SELECT`. It sees only the wanted events.
    pub async fn query(
        &mut self,
        sql: &str,
        max_rows: usize,
        wanted: &WantedEvents,
        tables: &[QueriedTable],
    ) -> Result<QueryPage> {
        self.ask(&json!({
            "operation": "query",
            "sql": sql,
            "max_rows": max_rows,
            "wanted": wanted,
            "tables": tables,
        }))
        .await
    }

    /// For each file that the value index has, whether an event in it has one of the values. `index` has the paths of
    /// the index itself.
    pub async fn look_up(
        &mut self,
        values: &[Entity],
        index: &[&str],
    ) -> Result<Vec<(String, bool)>> {
        self.ask(&json!({ "operation": "look_up", "values": values, "index": index }))
            .await
    }

    /// All outdated copies of some events. Only events are there for which the table of these copies says something
    /// else.
    pub async fn outdated_copies(
        &mut self,
        max_events: usize,
        tables: &[QueriedTable],
    ) -> Result<Vec<CopiesOfEvent>> {
        self.ask(&json!({
            "operation": "outdated_copies",
            "max_events": max_events,
            "tables": tables,
        }))
        .await
    }

    async fn ask<T: DeserializeOwned>(&mut self, request: &Value) -> Result<T> {
        // It goes back only after a complete reply. Otherwise a late reply could be taken for the next one.
        let mut worker = match self.running.take() {
            Some(worker) => worker,
            None => RunningWorker::start(&self.settings)?,
        };
        let line = timeout(self.settings.time_limit, worker.exchange(request))
            .await
            .map_err(|_| unavailable("it took too long"))??;
        self.running = Some(worker);
        match serde_json::from_str(&line).map_err(unavailable)? {
            Reply::Answer(answer) => serde_json::from_value(answer).map_err(unavailable),
            Reply::Error { kind, message } => Err(InterfaceError::new(kind, message)),
        }
    }
}

impl RunningWorker {
    fn start(settings: &WorkerSettings) -> Result<Self> {
        let mut process = Command::new(&settings.program)
            .arg(settings.place.argument())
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
