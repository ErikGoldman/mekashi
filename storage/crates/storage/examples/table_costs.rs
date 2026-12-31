//! Measures what a long history costs, in tables on this machine: make load-test-tables

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use iceberg_tables::{Day, Days, TableFiles, TablePlace, TablePrograms, TableStore};
use serde_json::{Value, json};
use siem_contracts::interfaces::{BlobPage, BlobStore};
use siem_contracts::{BlobPath, Result, SnapshotId, SystemClock, TableName, Timestamp};
use storage::{Commit, IcebergTables, Tables};
use tempfile::TempDir;

const SAVES: [u64; 7] = [1, 250, 500, 1_000, 2_000, 5_000, 10_000];
/// How often each is measured. The median counts.
const REPETITIONS: u64 = 5;

const DAYS: i32 = 3 * 365;
const COMMITS_OF_A_DAY: i64 = 4;

const DAY_MS: i64 = 86_400_000;

#[tokio::main]
async fn main() {
    measure_saves(false).await;
    measure_saves(true).await;
    measure_searches().await;
}

/// Without rows, a save only writes the lists.
async fn measure_saves(with_rows: bool) {
    let folder = TempDir::new().unwrap();
    let (tables, _) = open(&folder);
    println!("\nsaves with rows: {with_rows}\n saves  this one  metadata file");
    let mut head = None;
    let mut saves = 0;
    for goal in SAVES {
        while saves + 1 < goal {
            head = Some(save(&tables, head, saves, with_rows).await);
            saves += 1;
            if with_rows && saves % 10 == 0 {
                tables.merge_small_files().await.unwrap();
                head = tables
                    .commits_after(TableName::Events, head.as_ref())
                    .await
                    .unwrap()
                    .head;
            }
        }
        let mut times = Vec::new();
        for _ in 0..REPETITIONS {
            let started = Instant::now();
            head = Some(save(&tables, head, saves, with_rows).await);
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
    fresh.commits_after(TableName::Events, None).await.unwrap();
    println!(
        "a new process reads the whole history in {}",
        in_ms(started.elapsed())
    );
}

async fn save(
    tables: &IcebergTables,
    base: Option<SnapshotId>,
    number: u64,
    with_rows: bool,
) -> SnapshotId {
    let raw_object_id = format!("{number:032x}");
    let rows = match with_rows {
        true => vec![event(&raw_object_id, 0)],
        false => Vec::new(),
    };
    let commit = Commit {
        table: TableName::Events,
        base,
        files: Vec::new(),
        rows,
        replaced_raw_objects: Vec::new(),
        items: vec![
            json!({ "raw_object_id": raw_object_id, "promotion_seq": 1, "announced": false }),
        ],
    };
    tables.commit(&commit).await.unwrap()
}

/// A process that starts now looks for the files of two days in a table with years of events.
async fn measure_searches() {
    let folder = TempDir::new().unwrap();
    let (tables, _) = open(&folder);
    let mut head = None;
    for number in 0..i64::from(DAYS) * COMMITS_OF_A_DAY {
        let time = number * DAY_MS / COMMITS_OF_A_DAY;
        let commit = Commit {
            table: TableName::Events,
            base: head,
            files: Vec::new(),
            rows: vec![event(&number.to_string(), time)],
            replaced_raw_objects: Vec::new(),
            items: Vec::new(),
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
        "entities": [{ "type": "ip", "value": id }],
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
    let staged = place.files.blobs.clone();
    let programs = built_programs();
    let limit = Duration::from_secs(30);
    let programs = TablePrograms {
        change: Arc::new(ProgramClient::of_decision(&programs, limit)),
        search: Arc::new(ProgramClient::of_decision(&programs, limit)),
        merge: Arc::new(ProgramClient::of_decision(&programs, limit)),
    };
    let store = TableStore::new(place, programs, Arc::new(SystemClock));
    (IcebergTables::new(store, staged), read)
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
