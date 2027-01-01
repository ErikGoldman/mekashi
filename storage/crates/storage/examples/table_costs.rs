//! Measures what a long history costs, in tables on this machine: make load-test-tables

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use futures::future::join_all;
use iceberg_tables::{
    Day, Days, Schema, TableFiles, TablePlace, TablePrograms, TableStore, rows_from_json,
};
use serde_json::{Value, json};
use siem_contracts::interfaces::{BlobPage, BlobStore, Queue};
use siem_contracts::table_parts::{FIRST_PART, PerPart, TablePart};
use siem_contracts::testing::{MemoryKv, MemoryQueue};
use siem_contracts::{BlobPath, Result, SnapshotId, SystemClock, TableName, Timestamp};
use storage::{
    Commit, CommittedFiles, IcebergTables, ReplacedFiles, RowWriter, Stores, TableTurns, Tables,
    TidyCommitter, TidyPlanner, TidyWorker, definition,
};
use tempfile::TempDir;

const SAVES: [u64; 4] = [1, 100, 500, 1_000];
/// How often each is measured. The median counts.
const REPETITIONS: u64 = 5;

const DAYS: i32 = 3 * 365;
const COMMITS_OF_A_DAY: i64 = 4;

const DAY_MS: i64 = 86_400_000;

/// As many as the committers leave.
const LISTED_COMMITS: usize = 5;
const FILES_OF_A_COMMIT: usize = 1_000;
const COMMITS_OF_FILES: usize = 25;

#[tokio::main]
async fn main() {
    measure_saves(false).await;
    measure_saves(true).await;
    measure_finished_files().await;
    measure_searches().await;
}

/// Without rows, a save only writes the lists.
async fn measure_saves(with_rows: bool) {
    let folder = TempDir::new().unwrap();
    let (tables, _) = open(&folder);
    let tables = Arc::new(tables);
    let tidying = Tidying::of(&tables, &folder);
    println!("\nsaves with rows: {with_rows}\n saves  this one  metadata file");
    let mut listed = Listed::default();
    let mut saves = 0;
    for goal in SAVES {
        while saves + 1 < goal {
            save(&tables, &mut listed, saves, with_rows).await;
            saves += 1;
            if with_rows && saves % 10 == 0 {
                tidying.tidy().await;
                let past = tables.listed_commits(EVENTS).await;
                listed.head = past.unwrap().head;
            }
        }
        let mut times = Vec::new();
        for _ in 0..REPETITIONS {
            let started = Instant::now();
            save(&tables, &mut listed, saves, with_rows).await;
            times.push(started.elapsed());
            saves += 1;
        }
        println!(
            "{goal:6}  {:>8}  {:>7} KB",
            in_ms(median(times)),
            newest_metadata_bytes(&folder) / 1_000
        );
    }
    let (fresh, _) = open(&folder);
    let started = Instant::now();
    fresh.listed_commits(EVENTS).await.unwrap();
    println!(
        "a new process reads what the table lists in {}",
        in_ms(started.elapsed())
    );
}

const EVENTS: TablePart = TablePart::first_of(TableName::Events);

/// All that merges the files, in this process.
struct Tidying {
    planner: TidyPlanner,
    worker: TidyWorker,
    committer: TidyCommitter,
    tasks: Arc<MemoryQueue>,
    tidied: Arc<MemoryQueue>,
}

impl Tidying {
    fn of(tables: &Arc<IcebergTables>, folder: &TempDir) -> Self {
        let (tasks, tidied) = (Arc::<MemoryQueue>::default(), Arc::<MemoryQueue>::default());
        let clock = Arc::new(SystemClock);
        let files = local_adapters::tables_in(folder.path()).unwrap().files;
        let stores = Stores {
            tables: tables.clone(),
            kv: Arc::new(MemoryKv::new(clock.clone())),
            turns: TableTurns::default(),
        };
        Self {
            planner: TidyPlanner::new(
                tables.clone(),
                FIRST_PART,
                tasks.clone(),
                tidied.clone(),
                clock.clone(),
            ),
            worker: TidyWorker {
                rows: RowWriter {
                    files: files.clone(),
                    clock: clock.clone(),
                },
                tidied: PerPart::new(|_| -> Arc<dyn Queue> { tidied.clone() }),
            },
            committer: TidyCommitter {
                stores,
                replaced: ReplacedFiles {
                    blobs: files.blobs.clone(),
                    clock: clock.clone(),
                },
            },
            tasks,
            tidied,
        }
    }

    async fn tidy(&self) {
        self.planner.plan().await.unwrap();
        self.tasks.deliver(&self.worker, 1_000).await.unwrap();
        self.tidied.deliver(&self.committer, 1_000).await.unwrap();
    }
}

/// A table lists only its newest commits, as it does for the committers.
#[derive(Default)]
struct Listed {
    head: Option<SnapshotId>,
    commits: VecDeque<SnapshotId>,
}

impl Listed {
    async fn commit(&mut self, tables: &IcebergTables, commit: Commit) {
        let is_full = self.commits.len() == LISTED_COMMITS;
        let commit = Commit {
            base: self.head.take(),
            forgotten: is_full.then(|| self.commits.pop_front()).flatten(),
            ..commit
        };
        let landed = tables.commit(&commit).await.unwrap();
        self.commits.push_back(landed.clone());
        self.head = Some(landed);
    }
}

fn empty_commit() -> Commit {
    Commit {
        table: EVENTS,
        base: None,
        files: Vec::new(),
        rows: Vec::new(),
        replaced: Vec::new(),
        items: Vec::new(),
        forgotten: None,
    }
}

fn item(raw_object_id: &str) -> Value {
    json!({ "raw_object_id": raw_object_id, "promotion_seq": 1, "parser_id": "p" })
}

async fn save(tables: &IcebergTables, listed: &mut Listed, number: u64, with_rows: bool) {
    let raw_object_id = format!("{number:032x}");
    let rows = match with_rows {
        true => vec![event(&raw_object_id, 0)],
        false => Vec::new(),
    };
    let commit = Commit {
        rows,
        items: vec![item(&raw_object_id)],
        ..empty_commit()
    };
    listed.commit(tables, commit).await;
}

/// The files are there already, as if many had written them at the same time.
async fn measure_finished_files() {
    let folder = TempDir::new().unwrap();
    let (tables, _) = open(&folder);
    let writer = RowWriter {
        files: local_adapters::tables_in(folder.path()).unwrap().files,
        clock: Arc::new(SystemClock),
    };
    let schema = Schema::new(&definition(EVENTS).columns);
    let mut listed = Listed::default();
    println!("\ncommits of {FILES_OF_A_COMMIT} finished files\n files  this one");
    for number in 1..=COMMITS_OF_FILES {
        let written = (0..FILES_OF_A_COMMIT).map(async |file| {
            let id = format!("{number}-{file}");
            let rows = rows_from_json(&schema, &[event(&id, 0)]).unwrap();
            let files = writer.write(EVENTS, &id, vec![rows]).await.unwrap();
            let committed = CommittedFiles {
                files,
                row_count: 1,
            };
            (committed, item(&id))
        });
        let (files, items) = join_all(written).await.into_iter().unzip();
        let commit = Commit {
            files,
            items,
            ..empty_commit()
        };
        let started = Instant::now();
        listed.commit(&tables, commit).await;
        println!(
            "{:6}  {:>8}",
            number * FILES_OF_A_COMMIT,
            in_ms(started.elapsed())
        );
    }
}

/// A process that starts now looks for the files of two days in a table with years of events.
async fn measure_searches() {
    let folder = TempDir::new().unwrap();
    let (tables, _) = open(&folder);
    let mut head = None;
    for number in 0..i64::from(DAYS) * COMMITS_OF_A_DAY {
        let time = number * DAY_MS / COMMITS_OF_A_DAY;
        let commit = Commit {
            base: head,
            rows: vec![event(&number.to_string(), time)],
            ..empty_commit()
        };
        head = Some(tables.commit(&commit).await.unwrap());
    }
    println!("\na table with {DAYS} days and {COMMITS_OF_A_DAY} files for each");
    for (name, days) in [
        ("two days", Days::Within(Day(DAYS - 2)..=Day(DAYS - 1))),
        ("all days", Days::All),
    ] {
        let (fresh, read) = open(&folder);
        let started = Instant::now();
        let files = fresh.files(TableName::Events, &days).await.unwrap().len();
        let first = started.elapsed();
        let started = Instant::now();
        fresh.files(TableName::Events, &days).await.unwrap();
        let again = started.elapsed();
        let Read {
            files: opened,
            bytes,
        } = *read.lock().unwrap();
        println!(
            "{name}: {files} files, found in {} with {opened} reads of {} KB, and again in {}",
            in_ms(first),
            bytes / 1_000,
            in_ms(again)
        );
    }
}

fn event(id: &str, unix_ms: i64) -> Value {
    json!({
        "schema_version": 1, "trace_id": "t", "event_id": id, "record_id": id, "position": 0,
        "raw_object_id": id, "source_id": "syslog", "parser_id": "p", "promotion_seq": 1,
        "event_time": Timestamp::from_unix_ms(unix_ms).unwrap(), "ocsf": "{}", "unmapped": "{}",
        "received_at": Timestamp::from_unix_ms(unix_ms).unwrap(),
        "entities": [{ "type": "ip", "value": id }],
        "indexed_values": [{ "type": "ip", "value": id }],
    })
}

#[derive(Clone, Copy, Default)]
struct Read {
    files: usize,
    bytes: usize,
}

/// Counts what is read.
struct CountedBlobs {
    inner: Arc<dyn BlobStore>,
    read: Arc<Mutex<Read>>,
}

#[async_trait]
impl BlobStore for CountedBlobs {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        self.inner.put_new(path, data).await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        let data = self.inner.get(path).await?;
        let mut read = self.read.lock().unwrap();
        read.files += 1;
        read.bytes += data.len();
        Ok(data)
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.inner.get_range(path, offset, length).await
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        self.inner.list(prefix, page, limit).await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.inner.delete(path).await
    }
}

/// Like a process that has just started.
fn open(folder: &TempDir) -> (IcebergTables, Arc<Mutex<Read>>) {
    let place = local_adapters::tables_in(folder.path()).unwrap();
    let read = Arc::new(Mutex::new(Read::default()));
    let blobs = CountedBlobs {
        inner: place.files.blobs.clone(),
        read: read.clone(),
    };
    let place = TablePlace {
        catalog: place.catalog,
        files: TableFiles {
            blobs: Arc::new(blobs),
            root: place.files.root,
        },
    };
    let programs = built_programs();
    let limit = Duration::from_secs(30);
    let programs = TablePrograms {
        change: Arc::new(ProgramClient::of_decision(&programs, limit)),
        search: Arc::new(ProgramClient::of_decision(&programs, limit)),
        merge: Arc::new(ProgramClient::of_decision(&programs, limit)),
    };
    let store = TableStore::new(place, programs, Arc::new(SystemClock));
    (IcebergTables::new(store), read)
}

fn newest_metadata_bytes(folder: &TempDir) -> u64 {
    let files = std::fs::read_dir(folder.path().join("tables/siem/events/metadata")).unwrap();
    let files = files.map(|file| file.unwrap());
    let metadata = files.filter(|file| file.file_name().to_string_lossy().ends_with(".json"));
    let newest = metadata.max_by_key(|file| file.file_name()).unwrap();
    newest.metadata().unwrap().len()
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn in_ms(time: Duration) -> String {
    format!("{:.1} ms", time.as_secs_f64() * 1_000.0)
}
