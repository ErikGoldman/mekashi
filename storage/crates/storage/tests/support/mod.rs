//! Tables in a new place, and other libraries that look at them.

#![allow(dead_code, reason = "each test file uses a part of it")]

pub mod scenarios;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use iceberg_tables::{Days, TableFiles, TablePlace, TablePrograms, TableStore, rows_from_json};
use serde_json::{Value, json};
use siem_contracts::testing::{MemoryKv, MemoryQueue};
use siem_contracts::{SnapshotId, SystemClock, TableName};
use storage::{
    Commit, CommittedFiles, IcebergTables, RowWriter, Stores, TableTurns, Tables, TidyCommitter,
    TidyPlan, TidyPlanner, TidyWorker, definition,
};
use tokio::process::Command;

const PROGRAM_TIME_LIMIT: Duration = Duration::from_secs(30);

/// Where the tables of one test are. Nobody has used it before.
#[async_trait]
pub trait Place: Sync {
    async fn tables(&self) -> TablePlace;

    /// Tells `iceberg-checker` where the tables are.
    fn show_to(&self, checker: &mut Command);

    /// Knows nothing of what others did here before.
    async fn open(&self) -> TestTables {
        let place = self.tables().await;
        let files = place.files.clone();
        let store = TableStore::new(place, programs(), Arc::new(SystemClock));
        let tables = Arc::new(IcebergTables::new(store));
        TestTables {
            tidying: Tidying::new(&tables, files.clone()),
            tables,
            rows: RowWriter { files },
        }
    }

    /// What PyIceberg and DuckDB read. `make setup` installs the program.
    async fn read_with_others(&self, table: &str) -> Value {
        let seen = self.check("read", &json!({ "table": table })).await;
        assert_eq!(
            sorted(&seen["rows"]),
            sorted(&seen["rows_in_duckdb"]),
            "PyIceberg and DuckDB read {table} differently"
        );
        seen
    }

    /// Commits as Storage did when it used PyIceberg.
    async fn commit_as_before(
        &self,
        table: &str,
        rows: &[Value],
        items: &[Value],
        replaced: &[&str],
    ) -> SnapshotId {
        let request = json!({ "table": table, "rows": rows, "items": items, "replaced": replaced });
        serde_json::from_value(self.check("commit", &request).await).unwrap()
    }

    async fn check(&self, operation: &str, request: &Value) -> Value {
        let mut command = Command::new(repository().join(".venv/bin/iceberg-checker"));
        self.show_to(&mut command);
        let output = command.args([operation, &request.to_string()]).output();
        let output = output.await.unwrap();
        let errors = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{operation}: {errors}");
        serde_json::from_slice(&output.stdout).unwrap()
    }
}

pub fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

pub fn programs() -> TablePrograms {
    let folder = built_programs();
    TablePrograms {
        change: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
        search: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
        merge: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
    }
}

pub struct TestTables {
    pub tables: Arc<IcebergTables>,
    rows: RowWriter,
    pub tidying: Tidying,
}

/// The three parts of the work on the files, with queues in memory between them.
pub struct Tidying {
    pub planner: TidyPlanner,
    pub worker: TidyWorker,
    pub committer: TidyCommitter,
    pub tasks: Arc<MemoryQueue>,
    pub tidied: Arc<MemoryQueue>,
}

impl Tidying {
    fn new(tables: &Arc<IcebergTables>, files: TableFiles) -> Self {
        let (tasks, tidied) = (
            Arc::new(MemoryQueue::default()),
            Arc::new(MemoryQueue::default()),
        );
        let clock = Arc::new(SystemClock);
        Self {
            planner: TidyPlanner::new(tables.clone(), tasks.clone(), tidied.clone(), clock),
            worker: TidyWorker {
                files,
                tidied: tidied.clone(),
            },
            committer: TidyCommitter {
                stores: Stores {
                    tables: tables.clone(),
                    kv: Arc::new(MemoryKv::new(Arc::new(SystemClock))),
                    turns: TableTurns::default(),
                },
            },
            tasks,
            tidied,
        }
    }

    /// Does all that is to be done now.
    pub async fn tidy(&self) -> TidyPlan {
        let plan = self.planner.plan().await.unwrap();
        self.work().await;
        plan
    }

    pub async fn work(&self) {
        while self.tasks.waiting() > 0 {
            self.tasks.deliver(&self.worker, 1).await.unwrap();
        }
        self.tidied.deliver(&self.committer, 1_000).await.unwrap();
        assert_eq!(self.tasks.waiting() + self.tidied.waiting(), 0);
        assert!(self.tasks.dead_letters().is_empty() && self.tidied.dead_letters().is_empty());
    }
}

impl TestTables {
    pub async fn head(&self, table: TableName) -> Option<SnapshotId> {
        self.tables.listed_commits(table).await.unwrap().head
    }

    /// On top of what is there.
    pub async fn commit(&self, commit: Commit) -> SnapshotId {
        let base = self.head(commit.table).await;
        self.tables
            .commit(&Commit { base, ..commit })
            .await
            .unwrap()
    }

    /// Writes files as a stage does.
    pub async fn write(&self, name: &str, table: TableName, rows: &[Value]) -> CommittedFiles {
        let schema = iceberg_tables::Schema::new(&definition(table).columns);
        let rows = rows_from_json(&schema, rows).unwrap();
        let row_count = rows.num_rows() as u64;
        CommittedFiles {
            files: self.rows.write(table, name, rows).await.unwrap(),
            row_count,
        }
    }

    pub async fn file_count(&self, table: TableName) -> usize {
        self.tables.files(table, &Days::All).await.unwrap().len()
    }
}

/// Without a file and without items.
pub fn empty_commit(table: TableName) -> Commit {
    Commit {
        table,
        base: None,
        files: Vec::new(),
        rows: Vec::new(),
        replaced_raw_objects: Vec::new(),
        items: Vec::new(),
        forgotten: None,
    }
}

pub fn events_commit(rows: Vec<Value>) -> Commit {
    Commit {
        rows,
        ..empty_commit(TableName::Events)
    }
}

pub fn replacing(raw_object_id: &str, commit: Commit) -> Commit {
    Commit {
        replaced_raw_objects: vec![raw_object_id.try_into().unwrap()],
        ..commit
    }
}

/// `day` is in January 2026.
pub fn event(event_id: &str, raw_object_id: &str, day: u32, ip: &str) -> Value {
    json!({
        "schema_version": 1, "trace_id": "t", "event_id": event_id, "record_id": "r", "position": 0,
        "raw_object_id": raw_object_id, "source_id": "syslog", "parser_id": "p", "promotion_seq": 1,
        "event_time": format!("2026-01-{day:02}T10:00:00.123Z"), "ocsf": "{\"a\": 1}", "unmapped": "{}",
        "received_at": "2026-02-01T00:00:00.000Z",
        "entities": [{ "type": "ip", "value": ip }], "indexed_values": [{ "type": "ip", "value": ip }],
    })
}

/// As texts, because objects have no order.
pub fn sorted(rows: &Value) -> Vec<String> {
    let rows = rows.as_array().unwrap().iter();
    let mut rows: Vec<String> = rows.map(Value::to_string).collect();
    rows.sort();
    rows
}

/// The values of one field in what another library read, in order.
pub fn field(seen: &Value, name: &str) -> Vec<String> {
    let rows = seen["rows"].as_array().unwrap().iter();
    let mut values: Vec<String> = rows
        .map(|row| match &row[name] {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .collect();
    values.sort();
    values
}
