//! The library with the proved programs, on tables that Storage does not have.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::ops::RangeInclusive;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arrow::array::AsArray;
use arrow::datatypes::Int64Type;
use async_trait::async_trait;
use decision_programs::{ProgramClient, built_programs};
use futures::future::{BoxFuture, try_join_all};
use iceberg_tables::ColumnKind::Single;
use iceberg_tables::{
    Catalog, Change, Column, Day, Days, FileSwap, MergeLimits, NewTable, OldFile, PlannedFile,
    Primitive, Replaced, Schema, SeenManifests, Swapped, Table, TableDefinition, TableFiles,
    TablePlace, TablePrograms, TableStore, WantedRows, rows_from_json,
};
use serde_json::{Value, json};
use siem_contracts::interfaces::{BlobPage, BlobStore};
use siem_contracts::{BlobPath, ErrorKind, FinishedFile, InterfaceError, Result, SystemClock};
use tempfile::TempDir;
use tokio::process::Command;

const PROGRAM_TIME_LIMIT: Duration = Duration::from_secs(30);
const NAME: &str = "sightings";
const DAY_MS: i64 = 86_400_000;

/// A row can lack its time, and then it has no day.
fn definition() -> TableDefinition {
    TableDefinition {
        name: NAME.to_owned(),
        columns: vec![
            Column::required("owner", Single(Primitive::String)),
            Column::required("number", Single(Primitive::Long)),
            Column::optional("seen_at", Single(Primitive::Timestamptz)),
        ],
        day_of: Some("seen_at"),
        sorted_by: &[],
    }
}

fn open(place: TablePlace) -> TableStore {
    let folder = built_programs();
    let programs = TablePrograms {
        change: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
        search: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
        merge: Arc::new(ProgramClient::of_decision(&folder, PROGRAM_TIME_LIMIT)),
    };
    TableStore::new(place, programs, Arc::new(SystemClock))
}

fn place(folder: &TempDir) -> TablePlace {
    local_adapters::tables_in(folder.path()).unwrap()
}

fn sighting(owner: &str, number: i64, day: Option<i32>) -> Value {
    let seen_at = day.map(|day| i64::from(day) * DAY_MS + number % DAY_MS);
    let seen_at = seen_at.map(|time| siem_contracts::Timestamp::from_unix_ms(time).unwrap());
    json!({ "owner": owner, "number": number, "seen_at": seen_at })
}

async fn table(store: &TableStore) -> Table {
    store.find_or_create(&definition()).await.unwrap()
}

fn adding<'a>(table: &Table, rows: &[Value]) -> Change<'a> {
    Change {
        added: vec![rows_from_json(table.schema(), rows).unwrap()],
        ..Change::default()
    }
}

/// On top of what is there.
async fn commit(store: &TableStore, rows: &[Value], replaced: &[String]) {
    let table = table(store).await;
    let files = store.files(&table, &Days::All).await.unwrap();
    let change = Change {
        replaced: Some(Replaced {
            column: "owner",
            texts: replaced,
            days: &files.iter().map(|file| file.day).collect(),
        }),
        ..adding(&table, rows)
    };
    store.commit(&table, table.head(), change).await.unwrap();
}

/// What PyIceberg and DuckDB read, which must be the same.
async fn read_with_others(folder: &TempDir) -> Value {
    let program = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../.venv/bin/iceberg-checker");
    let output = Command::new(program)
        .arg("local")
        .arg(folder.path())
        .args(["read", &json!({ "table": NAME }).to_string()])
        .output();
    let output = output.await.unwrap();
    let errors = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{errors}");
    let seen: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(numbers(&seen["rows"]), numbers(&seen["rows_in_duckdb"]));
    seen
}

fn numbers(rows: &Value) -> Vec<i64> {
    let rows = rows.as_array().unwrap().iter();
    let mut numbers: Vec<i64> = rows.map(|row| row["number"].as_i64().unwrap()).collect();
    numbers.sort_unstable();
    numbers
}

/// Happens once, at the next swap.
enum AtTheSwap {
    FailBefore,
    FailAfter,
    First(BoxFuture<'static, ()>),
}

struct DisturbedCatalog {
    inner: Arc<dyn Catalog>,
    trouble: Mutex<Option<AtTheSwap>>,
}

#[async_trait]
impl Catalog for DisturbedCatalog {
    async fn metadata_location(&self, table: &str) -> Result<Option<String>> {
        self.inner.metadata_location(table).await
    }

    async fn create(&self, table: &NewTable<'_>) -> Result<()> {
        self.inner.create(table).await
    }

    async fn swap(&self, table: &str, old: &str, new: &str) -> Result<()> {
        let lost = || {
            Err(InterfaceError::new(
                ErrorKind::Retryable,
                "the connection is lost",
            ))
        };
        let trouble = self.trouble.lock().unwrap().take();
        match trouble {
            None => self.inner.swap(table, old, new).await,
            Some(AtTheSwap::FailBefore) => lost(),
            Some(AtTheSwap::FailAfter) => {
                self.inner.swap(table, old, new).await?;
                lost()
            }
            Some(AtTheSwap::First(others)) => {
                others.await;
                self.inner.swap(table, old, new).await
            }
        }
    }
}

/// A table with one row, in which something happens at the next swap.
async fn disturbed(folder: &TempDir, trouble: AtTheSwap) -> TableStore {
    commit(&open(place(folder)), &[sighting("a", 1, Some(1))], &[]).await;
    let TablePlace { catalog, files } = place(folder);
    let catalog = DisturbedCatalog {
        inner: catalog,
        trouble: Mutex::new(Some(trouble)),
    };
    open(TablePlace {
        catalog: Arc::new(catalog),
        files,
    })
}

#[tokio::test]
async fn a_crash_before_the_swap_changes_nothing() {
    let folder = TempDir::new().unwrap();
    let store = disturbed(&folder, AtTheSwap::FailBefore).await;
    let seen = table(&store).await;
    let rows = [sighting("a", 2, Some(1))];
    let error = store.commit(&seen, seen.head(), adding(&seen, &rows)).await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Retryable);
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [1]);
    // Its files are still there, and in nobody's way.
    store
        .commit(&seen, seen.head(), adding(&seen, &rows))
        .await
        .unwrap();
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [1, 2]);
}

#[tokio::test]
async fn a_commit_without_an_answer_is_not_repeated() {
    let folder = TempDir::new().unwrap();
    let store = disturbed(&folder, AtTheSwap::FailAfter).await;
    let seen = table(&store).await;
    let rows = [sighting("a", 2, Some(1))];
    let error = store.commit(&seen, seen.head(), adding(&seen, &rows)).await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Retryable);
    let now = table(&store).await;
    assert_eq!(now.snapshots().len(), seen.snapshots().len() + 1);
    for table in [&seen, &now] {
        let error = store.commit(table, seen.head(), adding(table, &rows)).await;
        assert_eq!(error.unwrap_err().kind, ErrorKind::Conflict);
    }
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [1, 2]);
}

#[tokio::test]
async fn the_slower_one_loses_even_at_the_last_moment() {
    let folder = TempDir::new().unwrap();
    let other = open(place(&folder));
    let others = Box::pin(async move { commit(&other, &[sighting("b", 2, Some(1))], &[]).await });
    let store = disturbed(&folder, AtTheSwap::First(others)).await;
    let seen = table(&store).await;
    let change = adding(&seen, &[sighting("c", 3, Some(1))]);
    let error = store.commit(&seen, seen.head(), change).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Conflict);
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [1, 2]);
}

const LIMITS: MergeLimits = MergeLimits {
    small_bytes: 1_000_000,
    most_bytes: 10_000_000,
    least_files: 3,
};

fn on(day: Option<Day>, file: &PlannedFile) -> OldFile {
    let address = file.address.clone();
    OldFile { address, day }
}

/// Does all of it in one process. Returns how many files were replaced.
async fn merge_small_files(store: &TableStore, table: &Table, limits: MergeLimits) -> usize {
    let files = store.files(table, &Days::All).await.unwrap();
    let chosen = store.choose_merges(files, limits).await.unwrap();
    let mut swaps = Vec::new();
    for old in &chosen {
        let rows = old
            .iter()
            .map(|file| store.files.all_rows(table.schema(), file));
        let rows = try_join_all(rows).await.unwrap();
        let definition = definition();
        let written = store.files.write_rows(&definition, "merged", rows);
        let written = written.await.unwrap();
        let described = written.iter().map(|file| store.describe(table, file));
        swaps.push(FileSwap {
            keeps_rows: true,
            replaced: old.iter().map(|file| on(file.day, file)).collect(),
            added: try_join_all(described).await.unwrap(),
        });
    }
    let results = store.swap_files(NAME, &swaps, None).await.unwrap();
    let done = results.iter().zip(&chosen);
    let done = done.filter(|(result, _)| **result == Swapped::Done);
    done.map(|(_, old)| old.len()).sum()
}

#[tokio::test]
async fn a_merge_that_loses_the_race_changes_nothing() {
    let folder = TempDir::new().unwrap();
    let other = open(place(&folder));
    let others = Box::pin(async move { commit(&other, &[], &["a".to_owned()]).await });
    let store = disturbed(&folder, AtTheSwap::First(others)).await;
    // This store has no trouble, so it can add files before.
    let calm = open(place(&folder));
    for number in 2..5 {
        commit(&calm, &[sighting("b", number, Some(1))], &[]).await;
    }
    let seen = table(&store).await;
    assert_eq!(merge_small_files(&store, &seen, LIMITS).await, 0);
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [2, 3, 4]);
    // It always looks at the newest table.
    let old = seen;
    assert_eq!(merge_small_files(&store, &old, LIMITS).await, 0);
    let now = table(&store).await;
    assert_eq!(merge_small_files(&store, &now, LIMITS).await, 3);
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), [2, 3, 4]);
}

/// One commit for many merges, of which each one stays right or does not happen.
#[tokio::test]
async fn swaps_that_cannot_happen_are_left_out() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    for number in 0..5 {
        commit(&store, &[sighting("a", number, Some(1))], &[]).await;
    }
    let seen = table(&store).await;
    let old = store.files(&seen, &Days::All).await.unwrap();
    let write = async |numbers: &[i64]| {
        let rows = numbers.iter().map(|it| sighting("a", *it, Some(1)));
        let rows = rows_from_json(seen.schema(), &rows.collect::<Vec<_>>()).unwrap();
        let definition = definition();
        let written = store.files.write_rows(&definition, "new", vec![rows]);
        written.await.unwrap().remove(0)
    };
    let number = async |file: &PlannedFile| {
        let rows = store.files.all_rows(seen.schema(), file).await.unwrap();
        rows.column(1).as_primitive::<Int64Type>().value(0)
    };
    let mut by_number = BTreeMap::new();
    for file in &old {
        by_number.insert(number(file).await, on(file.day, file));
    }
    let swap = async |keeps_rows, replaced: &[i64], added: Option<&FinishedFile>| {
        let added = added.map(|file| store.describe(&seen, file));
        FileSwap {
            keeps_rows,
            replaced: replaced.iter().map(|it| by_number[it].clone()).collect(),
            added: try_join_all(added).await.unwrap(),
        }
    };
    let (both, other) = (write(&[0, 1]).await, write(&[1, 2]).await);
    let too_few = write(&[2]).await;
    let swaps = [
        swap(true, &[0, 1], Some(&both)).await,
        swap(true, &[0, 1], Some(&both)).await,
        swap(true, &[1, 2], Some(&other)).await,
        swap(true, &[2, 3], Some(&too_few)).await,
        swap(false, &[4], None).await,
    ];
    let results = store.swap_files(NAME, &swaps, None).await.unwrap();
    let expected = [
        Swapped::Done,
        Swapped::TooLate,
        Swapped::TooLate,
        Swapped::OtherRows,
        Swapped::Done,
    ];
    assert_eq!(results, expected);
    assert_eq!(
        numbers(&read_with_others(&folder).await["rows"]),
        [0, 1, 2, 3]
    );

    let again = store.swap_files(NAME, &swaps[..1], None).await.unwrap();
    assert_eq!(again, [Swapped::TooLate]);
    let now = table(&store).await;
    assert_eq!(now.snapshots().len(), 6);
}

/// Otherwise a table that always changes would never get larger files.
#[tokio::test]
async fn a_merge_does_not_lose_to_changes_of_other_files() {
    let folder = TempDir::new().unwrap();
    let calm = open(place(&folder));
    let other = open(place(&folder));
    let others = Box::pin(async move { commit(&other, &[sighting("c", 5, Some(1))], &[]).await });
    let store = disturbed(&folder, AtTheSwap::First(others)).await;
    for number in 2..5 {
        commit(&calm, &[sighting("b", number, Some(1))], &[]).await;
    }
    let seen = table(&store).await;
    assert_eq!(merge_small_files(&store, &seen, LIMITS).await, 4);
    assert_eq!(
        numbers(&read_with_others(&folder).await["rows"]),
        [1, 2, 3, 4, 5]
    );
}

#[tokio::test]
async fn only_files_that_the_table_could_have_written_come_in() {
    let folder = TempDir::new().unwrap();
    let place = place(&folder);
    let files = place.files.clone();
    let store = open(place);
    let seen = table(&store).await;
    let rows = |definition: &TableDefinition, rows: &[Value]| {
        rows_from_json(&Schema::new(&definition.columns), rows).unwrap()
    };
    let without_days = TableDefinition {
        day_of: None,
        sorted_by: &[],
        ..definition()
    };
    let mut with_other_columns = definition();
    with_other_columns.columns.swap(0, 1);
    let elsewhere = TableDefinition {
        name: "others".to_owned(),
        ..definition()
    };
    let one_day = [sighting("a", 1, Some(1)), sighting("a", 2, Some(1))];
    for (written_for, sightings, why) in [
        (
            &without_days,
            &[sighting("a", 1, Some(1)), sighting("a", 2, Some(2))],
            "more than one day",
        ),
        (
            &without_days,
            &[sighting("a", 1, Some(1)), sighting("a", 2, None)],
            "no day",
        ),
        (&with_other_columns, &one_day, "other columns"),
        (&elsewhere, &one_day, "another folder"),
    ] {
        let written = files.write_rows(written_for, "x", vec![rows(written_for, sightings)]);
        let written = written.await.unwrap();
        let error = store.describe(&seen, &written[0]).await.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Permanent);
        assert!(error.to_string().contains(why), "{error}");
    }
    let definition = definition();
    let good = files.write_rows(&definition, "x", vec![rows(&definition, &one_day)]);
    let good = store
        .describe(&seen, &good.await.unwrap()[0])
        .await
        .unwrap();
    assert_eq!(good.rows(), 2);
    let change = Change {
        added_files: vec![good],
        ..Change::default()
    };
    store.commit(&seen, seen.head(), change).await.unwrap();
    let read = read_with_others(&folder).await;
    assert_eq!(numbers(&read["rows"]), [1, 2]);
}

/// Every reader opens all lists, so there must not be one for each change.
#[tokio::test]
async fn many_small_lists_of_files_become_one() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    for number in 0..45 {
        let table = table(&store).await;
        let change = adding(&table, &[sighting("a", number, Some(1))]);
        store.commit(&table, table.head(), change).await.unwrap();
    }
    let (fresh, read) = watched(&folder);
    let seen = table(&fresh).await;
    let files = fresh.files(&seen, &Days::All).await.unwrap();
    assert_eq!(files.len(), 45);
    let lists = read
        .lock()
        .unwrap()
        .iter()
        .filter(|path| path.ends_with(".avro"))
        .count();
    assert!(lists <= 21, "{lists} lists");
    let all: Vec<i64> = (0..45).collect();
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), all);
}

#[tokio::test]
async fn a_merge_keeps_to_its_limits() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    for number in 0..8 {
        commit(&store, &[sighting("a", number, Some(1))], &[]).await;
    }
    let seen = table(&store).await;
    let files = store.files(&seen, &Days::All).await.unwrap();
    let largest = files.iter().map(|file| file.bytes).max().unwrap();
    for limits in [
        MergeLimits {
            small_bytes: 1,
            ..LIMITS
        },
        MergeLimits {
            least_files: 9,
            ..LIMITS
        },
        MergeLimits {
            most_bytes: 2 * largest,
            ..LIMITS
        },
    ] {
        assert_eq!(merge_small_files(&store, &seen, limits).await, 0);
    }
    let five = MergeLimits {
        most_bytes: 5 * largest,
        ..LIMITS
    };
    assert_eq!(merge_small_files(&store, &seen, five).await, 8);
    assert_eq!(
        store
            .files(&table(&store).await, &Days::All)
            .await
            .unwrap()
            .len(),
        2
    );
    assert_eq!(
        numbers(&read_with_others(&folder).await["rows"]),
        (0..8).collect::<Vec<_>>()
    );
}

/// Notes what is read.
struct WatchedBlobs {
    inner: Arc<dyn BlobStore>,
    read: Arc<Mutex<Vec<String>>>,
    bytes_read: Arc<AtomicU64>,
}

impl WatchedBlobs {
    fn note(&self, path: &BlobPath) {
        self.read.lock().unwrap().push(path.to_string());
    }
}

#[async_trait]
impl BlobStore for WatchedBlobs {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        self.inner.put_new(path, data).await
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        self.note(path);
        self.inner.get(path).await
    }

    async fn get_range(&self, path: &BlobPath, offset: u64, length: u64) -> Result<Vec<u8>> {
        self.note(path);
        let read = self.inner.get_range(path, offset, length).await?;
        self.bytes_read.fetch_add(read.len() as u64, Relaxed);
        Ok(read)
    }

    async fn list(&self, prefix: &str, page: Option<&str>, limit: usize) -> Result<BlobPage> {
        self.inner.list(prefix, page, limit).await
    }

    async fn delete(&self, path: &BlobPath) -> Result<()> {
        self.inner.delete(path).await
    }
}

/// A store that read nothing yet.
fn watched(folder: &TempDir) -> (TableStore, Arc<Mutex<Vec<String>>>) {
    let TablePlace { catalog, files } = place(folder);
    let read = Arc::new(Mutex::new(Vec::new()));
    let blobs = WatchedBlobs {
        inner: files.blobs,
        read: read.clone(),
        bytes_read: Arc::default(),
    };
    let files = TableFiles {
        blobs: Arc::new(blobs),
        root: files.root,
    };
    (open(TablePlace { catalog, files }), read)
}

/// The days of the files, and how many files of the table the search for them read.
async fn plan(folder: &TempDir, days: RangeInclusive<i32>) -> (Vec<Option<i32>>, usize) {
    let (store, read) = watched(folder);
    let days = Days::Within(Day(*days.start())..=Day(*days.end()));
    let table = store.find(NAME).await.unwrap().unwrap();
    let files = store.files(&table, &days).await.unwrap();
    let mut days: Vec<_> = files
        .iter()
        .map(|file| file.day.map(|Day(day)| day))
        .collect();
    days.sort_unstable();
    let read = read.lock().unwrap();
    assert!(
        read.iter().all(|path| path.contains("/metadata/")),
        "{read:?}"
    );
    (days, read.len())
}

#[tokio::test]
async fn a_range_of_days_opens_only_the_manifests_of_these_days() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    // Fewer than those that become one.
    for day in 0..15 {
        commit(&store, &[sighting("a", i64::from(day), Some(day))], &[]).await;
    }
    // The metadata, the list, and a manifest for each day.
    assert_eq!(plan(&folder, 10..=11).await, (vec![Some(10), Some(11)], 4));
    assert_eq!(plan(&folder, 60..=70).await, (vec![], 2));

    // Its manifest has days on both sides of those that are wanted, so it must be opened.
    commit(
        &store,
        &[sighting("b", 60, Some(5)), sighting("b", 61, Some(12))],
        &[],
    )
    .await;
    assert_eq!(plan(&folder, 10..=11).await, (vec![Some(10), Some(11)], 5));
    // Nobody can say on which day one of these was.
    let rows = [sighting("c", 62, None), sighting("c", 63, Some(12))];
    commit(&store, &rows, &[]).await;
    assert_eq!(
        plan(&folder, 10..=11).await,
        (vec![None, Some(10), Some(11)], 6)
    );
    // A manifest without files is not opened.
    commit(&store, &[], &["b".to_owned(), "c".to_owned()]).await;
    assert_eq!(plan(&folder, 10..=11).await, (vec![Some(10), Some(11)], 4));
    let expected: Vec<i64> = (0..15).collect();
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), expected);
}

/// Many owners share a long beginning, so the shortened texts in the manifests are the same.
fn some_owner() -> String {
    let beginning = [
        "",
        "raw-2026-01-15T10:00:00-",
        "ÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿÿ",
        "\u{10ffff}\u{10ffff}",
    ];
    format!("{}{}", beginning[fastrand::usize(..4)], fastrand::u32(..6))
}

/// Compares with a list of rows in memory after each of many random changes.
#[tokio::test]
async fn the_rows_are_always_those_of_a_simple_list() {
    let seed = fastrand::u64(..);
    println!("seed {seed}");
    fastrand::seed(seed);
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    let mut model: Vec<(String, i64)> = Vec::new();
    let mut number = 0;
    for step in 0..80 {
        if fastrand::u32(..5) == 0 {
            let table = table(&store).await;
            merge_small_files(&store, &table, LIMITS).await;
        } else {
            let replaced: Vec<String> = (0..fastrand::usize(..3)).map(|_| some_owner()).collect();
            let rows: Vec<Value> = (0..fastrand::usize(..5))
                .map(|_| {
                    number += 1;
                    let day = (fastrand::u32(..6) > 0).then(|| fastrand::i32(-2..3));
                    sighting(&some_owner(), number, day)
                })
                .collect();
            commit(&store, &rows, &replaced).await;
            model.retain(|(owner, _)| !replaced.contains(owner));
            model.extend(rows.iter().map(|row| {
                let owner = row["owner"].as_str().unwrap().to_owned();
                (owner, row["number"].as_i64().unwrap())
            }));
        }
        let table = table(&store).await;
        let files = store.files(&table, &Days::All).await.unwrap();
        let rows: u64 = files.iter().map(|file| file.rows).sum();
        assert_eq!(rows, model.len() as u64, "step {step}");
        if step % 20 == 19 {
            let seen = read_with_others(&folder).await;
            let mut rows: Vec<_> = model.iter().map(|(_, number)| *number).collect();
            rows.sort_unstable();
            assert_eq!(numbers(&seen["rows"]), rows, "step {step}");
        }
    }
}

/// Another library can do more, and to ignore what it did would show wrong rows.
#[tokio::test]
async fn a_table_with_unknown_features_is_refused() {
    let folder = TempDir::new().unwrap();
    commit(&open(place(&folder)), &[sighting("a", 1, Some(1))], &[]).await;
    let store = open(place(&folder));
    let location = place(&folder)
        .catalog
        .metadata_location(NAME)
        .await
        .unwrap()
        .unwrap();
    let file = location.strip_prefix("file://").unwrap();
    let metadata: BTreeMap<String, Value> =
        serde_json::from_slice(&fs::read(file).unwrap()).unwrap();
    let schema = metadata["schemas"][0].clone();
    for (field, value) in [
        ("format-version", json!(3)),
        ("schemas", json!([schema, schema])),
        (
            "partition-specs",
            json!([{ "spec-id": 0, "fields": [
            { "source-id": 1, "field-id": 1000, "name": "owner", "transform": "identity" }
        ] }]),
        ),
    ] {
        let mut changed = metadata.clone();
        changed.insert(field.to_owned(), value);
        fs::write(file, serde_json::to_vec(&changed).unwrap()).unwrap();
        let error = store.find(NAME).await.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Permanent, "{field}");
    }
}

fn manifests_in(read: &Mutex<Vec<String>>) -> usize {
    let read = std::mem::take(&mut *read.lock().unwrap());
    let manifests = read.iter().filter(|path| path.ends_with(".avro"));
    manifests.filter(|path| !path.contains("/snap-")).count()
}

/// A table with years of days would otherwise need all of its manifests for each merge.
#[tokio::test]
async fn a_swap_opens_only_the_manifests_of_its_days() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    for day in 0..15 {
        commit(&store, &[sighting("a", i64::from(day), Some(day))], &[]).await;
    }
    let (fresh, read) = watched(&folder);
    let seen = table(&store).await;
    let old = store.files(&seen, &Days::only(Some(Day(4)))).await.unwrap();
    let swap = |day| FileSwap {
        keeps_rows: false,
        replaced: vec![on(Some(Day(day)), &old[0])],
        added: Vec::new(),
    };
    // The file is not there, so it stays.
    let results = fresh.swap_files(NAME, &[swap(5)], None).await.unwrap();
    assert_eq!(results, [Swapped::TooLate]);
    assert_eq!(manifests_in(&read), 1);
    let results = fresh.swap_files(NAME, &[swap(4)], None).await.unwrap();
    assert_eq!(results, [Swapped::Done]);
    assert_eq!(manifests_in(&read), 1);
}

#[tokio::test]
async fn a_day_has_changed_once_for_each_new_manifest() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    let mut seen = SeenManifests::default();
    let mut changed = async || {
        let table = table(&store).await;
        let days = store.changed_days(&table, &mut seen).await.unwrap();
        days.into_iter()
            .map(|day| day.map(|Day(day)| day))
            .collect::<Vec<_>>()
    };
    assert_eq!(changed().await, []);
    let rows = [
        sighting("a", 1, Some(1)),
        sighting("a", 2, Some(9)),
        sighting("a", 3, None),
    ];
    commit(&store, &rows, &[]).await;
    assert_eq!(changed().await, [None, Some(1), Some(9)]);
    assert_eq!(changed().await, []);
    commit(&store, &[sighting("a", 4, Some(3))], &[]).await;
    assert_eq!(changed().await, [Some(3)]);
}

/// A new parser would otherwise search years of files for a few rows.
#[tokio::test]
async fn a_replacement_opens_only_what_is_of_its_days() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    for day in 0..15 {
        commit(&store, &[sighting("a", i64::from(day), Some(day))], &[]).await;
    }
    let (fresh, read) = watched(&folder);
    let table = table(&fresh).await;
    let change = Change {
        replaced: Some(Replaced {
            column: "owner",
            texts: &["a".to_owned()],
            days: &[Some(Day(3)), Some(Day(8))].into(),
        }),
        ..Change::default()
    };
    fresh.commit(&table, table.head(), change).await.unwrap();
    let files: BTreeSet<_> = read.lock().unwrap().iter().cloned().collect();
    assert_eq!(
        files.iter().filter(|it| it.ends_with(".parquet")).count(),
        2
    );
    let mut rest: Vec<i64> = (0..15).collect();
    rest.retain(|number| ![3, 8].contains(number));
    assert_eq!(numbers(&read_with_others(&folder).await["rows"]), rest);
}

/// A search would otherwise read whole files for a few rows.
#[tokio::test]
async fn a_search_reads_only_the_blocks_that_can_have_the_text() {
    let folder = TempDir::new().unwrap();
    let store = open(place(&folder));
    let definition = TableDefinition {
        name: "words".to_owned(),
        columns: vec![
            Column::required("word", Single(Primitive::String)),
            Column::required("number", Single(Primitive::Long)),
        ],
        day_of: None,
        sorted_by: &["word", "number"],
    };
    let table = store.find_or_create(&definition).await.unwrap();
    // In another order than that of the table, and each text twice.
    let rows = (0..100_000_u32).map(|number| {
        let word = number.wrapping_mul(7_919) % 50_000;
        json!({ "word": format!("{word:05}"), "number": number })
    });
    let rows = rows_from_json(table.schema(), &rows.collect::<Vec<_>>()).unwrap();
    let written = store.files.write_rows(&definition, "words", vec![rows]);
    let written = written.await.unwrap().remove(0);
    let file = store.files.look_at(&definition, &written).await.unwrap();

    let bytes_read = Arc::new(AtomicU64::new(0));
    let blobs = WatchedBlobs {
        inner: store.files.blobs.clone(),
        read: Arc::default(),
        bytes_read: bytes_read.clone(),
    };
    let files = TableFiles {
        blobs: Arc::new(blobs),
        root: store.files.root.clone(),
    };
    let texts = BTreeSet::from(["12345", "nothing", "49999"]);
    let wanted = WantedRows {
        column: "word",
        texts: &texts,
    };
    let found = files.rows_with(&file, &["number"], wanted).await.unwrap();
    let words = found.iter().flat_map(|rows| {
        let words = rows["word"].as_string::<i32>().iter().flatten();
        words.map(str::to_owned)
    });
    assert_eq!(
        words.collect::<Vec<_>>(),
        ["12345", "12345", "49999", "49999"]
    );
    let read = bytes_read.load(Relaxed);
    assert!(read < written.bytes / 2, "{read} of {}", written.bytes);
}
