//! Queries with the real Python program and the proved programs. `make setup` and `make stages` make them.

#[path = "support/local.rs"]
mod local;
mod support;

use std::sync::Arc;
use std::time::Duration;

use decision_programs::{ProgramClient, built_programs};
use iceberg_tables::{Schema, rows_from_json};
use local::LocalPlace;
use serde_json::{Value, json};
use siem_contracts::decisions::{QueryRoute, RouteDecision};
use siem_contracts::interfaces::{QueryEngine, Queue};
use siem_contracts::table_parts::{PartNumber, TablePart};
use siem_contracts::testing::{FakeDecisionProgram, MemoryQueue};
use siem_contracts::{
    Entity, ErrorKind, Id, QueryPage, QueryRequest, QueryStatus, Result, SearchTask, SystemClock,
    TableName, Timestamp,
};
use storage::{
    Commit, DuckDbEngine, Searcher, SharedSearches, StoragePlace, WorkerSettings, definition,
};
use support::{Place, TestTables, empty_commit, event, events_commit, replacing, repository};

const ENDLESS: &str =
    "SELECT count(*) FROM range(1000000000) a, range(1000000000) b WHERE a.range * b.range % 7 = 3";

fn settings() -> WorkerSettings {
    WorkerSettings {
        program: repository().join(".venv/bin/storage-worker"),
        place: StoragePlace::Local,
        time_limit: Duration::from_secs(60),
    }
}

fn request(sql: &str) -> QueryRequest {
    let request = json!({
        "context": {
            "request_id": "r1",
            "trace_id": "00000000000000000000000000000001",
            "stage": "console",
        },
        "sql": sql,
        "max_cost_microusd": 0,
    });
    serde_json::from_value(request).unwrap()
}

fn having(ip: &str) -> Vec<Entity> {
    serde_json::from_value(json!([{ "type": "ip", "value": ip }])).unwrap()
}

fn engine(here: &TestTables, route: FakeDecisionProgram<QueryRoute>) -> DuckDbEngine {
    DuckDbEngine::new(
        settings(),
        here.tables.clone(),
        Arc::new(route),
        never_shared(),
    )
}

fn never_shared() -> SharedSearches {
    SharedSearches {
        tasks: Arc::new(MemoryQueue::default()),
        clock: Arc::new(SystemClock),
        least_bytes: u64::MAX,
        // Each file gets a task of its own.
        task_bytes: 1,
    }
}

async fn finish(engine: &DuckDbEngine, query_id: &Id) -> QueryStatus {
    loop {
        match engine.status(query_id).await.unwrap() {
            QueryStatus::Running => tokio::time::sleep(Duration::from_millis(20)).await,
            ended => return ended,
        }
    }
}

async fn result(engine: &DuckDbEngine, sql: &str) -> Result<QueryPage> {
    let query_id = engine.run(&request(sql)).await?;
    finish(engine, &query_id).await;
    engine.results(&query_id, None).await
}

#[tokio::test]
async fn a_query_sees_what_was_committed() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let engine = engine(&here, FakeDecisionProgram::default());
    let sql = "SELECT stage, records_in, window_start, window_end FROM stage_stats";
    assert_eq!(
        result(&engine, sql).await.unwrap().rows,
        Vec::<Vec<Value>>::new()
    );
    let stat = json!({
        "schema_version": 1, "trace_id": "t", "stat_id": "1", "stage": "parse", "source_id": "syslog",
        "window": { "start": "2026-01-15T10:00:00.000Z", "end": "2026-01-15T10:05:00.000Z" },
        "records_in": 3, "records_out": 2, "failures": 1, "skipped": 0, "bytes": 9,
    });
    let commit = Commit {
        rows: vec![stat],
        ..empty_commit(TablePart::first_of(TableName::StageStats))
    };
    here.commit(commit).await;
    let expected = json!([
        "parse",
        3,
        "2026-01-15T10:00:00.000Z",
        "2026-01-15T10:05:00.000Z"
    ]);
    assert_eq!(
        json!(result(&engine, sql).await.unwrap().rows),
        json!([expected])
    );
}

#[tokio::test]
async fn a_worker_that_takes_too_long_fails_the_query() {
    let place = LocalPlace::new();
    let impatient = WorkerSettings {
        time_limit: Duration::from_millis(1),
        ..settings()
    };
    let here = place.open().await;
    let route = Arc::new(FakeDecisionProgram::<QueryRoute>::default());
    let engine = DuckDbEngine::new(impatient, here.tables.clone(), route, never_shared());
    let error = result(&engine, "SELECT 1").await.unwrap_err();
    assert!(error.message.contains("too long"), "{error}");
}

#[tokio::test]
async fn a_query_is_read_page_by_page() {
    let here = LocalPlace::new().open().await;
    let engine = engine(&here, FakeDecisionProgram::default());
    let sql = "SELECT range AS n FROM range(2500) ORDER BY n";
    let query_id = engine.run(&request(sql)).await.unwrap();
    finish(&engine, &query_id).await;
    let mut rows: Vec<Vec<Value>> = Vec::new();
    let mut page = None;
    loop {
        let read = engine.results(&query_id, page.as_deref()).await.unwrap();
        rows.extend(read.rows);
        page = read.next_page.map(|page| page.to_string());
        if page.is_none() {
            break;
        }
    }
    let expected: Vec<_> = (0..2500).map(|n| vec![json!(n)]).collect();
    assert_eq!(rows, expected);
}

#[tokio::test]
async fn a_query_can_fail_or_be_cancelled() {
    let here = LocalPlace::new().open().await;
    let engine = engine(&here, FakeDecisionProgram::default());
    let error = result(&engine, "SELECT oops FROM events_current").await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Permanent);

    let endless = engine.run(&request(ENDLESS)).await.unwrap();
    let error = engine.results(&endless, None).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Retryable);
    engine.cancel(&endless).await.unwrap();
    engine.cancel(&endless).await.unwrap();
    assert_eq!(
        engine.status(&endless).await.unwrap(),
        QueryStatus::Cancelled
    );
    let unknown = Id::try_from("unknown").unwrap();
    let error = engine.status(&unknown).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::NotFound);
}

/// The index is right, so whatever the program answers must be obeyed, and no answer must not hide an event.
#[tokio::test]
async fn a_query_about_a_value_reads_the_files_that_the_program_chose() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for ip in ["10.0.0.1", "10.0.0.2"] {
        here.commit(events_commit(vec![event(ip, "raw", 15, ip)]))
            .await;
    }
    here.tidying.tidy().await;

    let about = QueryRequest {
        having: having("10.0.0.1"),
        ..request("SELECT event_id FROM events_current")
    };
    for (reads, found) in [
        (Some(vec![true, true]), 1),
        (Some(vec![false, false]), 0),
        // A program that knows other files cannot be trusted.
        (Some(vec![false, false, false]), 1),
        (None, 1),
    ] {
        let route = FakeDecisionProgram::default();
        if let Some(reads) = &reads {
            route.answer_next(RouteDecision {
                reads: reads.clone(),
            });
        }
        let engine = engine(&here, route);
        let query_id = engine.run(&about).await.unwrap();
        finish(&engine, &query_id).await;
        let rows = engine.results(&query_id, None).await.unwrap().rows;
        assert_eq!(rows.len(), found, "{reads:?}");
    }
}

/// Asks the proved program. The estimate has the sizes of the files that are left.
#[tokio::test]
async fn the_index_leaves_files_out() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let ips = ["it's", "it", "both", "late"];
    for ip in &ips[..3] {
        let rows = vec![
            event(ip, "raw", 15, ip),
            event(&format!("{ip}-2"), "raw", 15, "all"),
        ];
        here.commit(events_commit(rows)).await;
    }
    let engine = engine_with_index(&here);
    let bytes = async |ip: Option<&str>| {
        let request = QueryRequest {
            having: ip.map_or(Vec::new(), having),
            ..request("SELECT event_id FROM events_current")
        };
        let query_id = engine.run(&request).await.unwrap();
        finish(&engine, &query_id).await;
        let rows = engine.results(&query_id, None).await.unwrap().rows.len();
        (rows, engine.estimate(&request).await.unwrap().scanned_bytes)
    };
    let (_, all) = bytes(None).await;
    // The index knows no file yet, so all are read.
    assert_eq!(bytes(Some("it's")).await, (1, all));
    here.tidying.tidy().await;
    let (rows, one) = bytes(Some("it's")).await;
    assert_eq!(rows, 1);
    assert!(0 < one && one < all / 2, "{one} of {all}");
    assert_eq!(bytes(Some("nobody")).await, (0, 0));
    assert_eq!(bytes(Some("all")).await, (3, all));
    here.commit(events_commit(vec![event("late", "raw", 15, "late")]))
        .await;
    let (rows, late) = bytes(Some("late")).await;
    assert_eq!(rows, 1);
    assert!(0 < late && late < all / 2, "{late} of {all}");
}

#[tokio::test]
async fn a_query_cannot_read_the_index() {
    let place = LocalPlace::new();
    let here = place.open().await;
    here.commit(events_commit(vec![event("1", "raw", 15, "x")]))
        .await;
    here.tidying.tidy().await;
    let engine = engine(&here, FakeDecisionProgram::default());
    let error = result(&engine, "SELECT * FROM value_index").await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Permanent);
}

/// `first` and `last` are days in January 2026.
fn about_days(first: u32, last: u32, sql: &str) -> QueryRequest {
    let window = json!({
        "start": format!("2026-01-{first:02}T00:00:00.000Z"),
        "end": format!("2026-01-{:02}T00:00:00.000Z", last + 1),
    });
    QueryRequest {
        window: serde_json::from_value(window).unwrap(),
        ..request(sql)
    }
}

/// Somebody who is there every day makes no query about one day slow.
#[tokio::test]
async fn a_query_about_a_day_reads_only_its_files() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let bytes = async |request: &QueryRequest| {
        let engine = engine(&here, FakeDecisionProgram::default());
        engine.estimate(request).await.unwrap().scanned_bytes
    };
    let sql = "SELECT event_id FROM events_current";
    let with_founder = |request| QueryRequest {
        having: having("founder"),
        ..request
    };
    let store = async |days: std::ops::RangeInclusive<u32>| {
        for day in days {
            let rows = vec![event(&format!("e{day}"), "raw", day, "founder")];
            here.commit(events_commit(rows)).await;
            here.tidying.tidy().await;
        }
    };
    store(20..=21).await;
    let one_day = with_founder(about_days(20, 20, sql));
    let at_first = bytes(&one_day).await;
    store(1..=19).await;
    assert_eq!(bytes(&one_day).await, at_first);
    assert!(bytes(&with_founder(request(sql))).await > 15 * at_first);

    let engine = engine(&here, FakeDecisionProgram::default());
    let query_id = engine
        .run(&with_founder(about_days(19, 20, sql)))
        .await
        .unwrap();
    finish(&engine, &query_id).await;
    let found = engine.results(&query_id, None).await.unwrap().rows;
    assert_eq!(found.len(), 2);
}

/// Otherwise the event would be missing from then on.
#[tokio::test]
async fn an_old_copy_is_found_again_when_the_better_one_goes_away() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let engine = engine(&here, FakeDecisionProgram::default());
    let found_on = async |day: u32| {
        let request = about_days(day, day, "SELECT raw_object_id FROM events_current");
        let query_id = engine.run(&request).await.unwrap();
        finish(&engine, &query_id).await;
        engine.results(&query_id, None).await.unwrap().rows.len()
    };
    let mut better = event("e", "raw2", 20, "x");
    better["promotion_seq"] = json!(2);
    for row in [event("e", "raw1", 10, "x"), better] {
        here.commit(events_commit(vec![row])).await;
    }
    assert_eq!(engine.list_outdated_copies().await.unwrap(), 1);
    assert_eq!((found_on(10).await, found_on(20).await), (0, 1));

    here.commit(replacing("raw2", events_commit(Vec::new())))
        .await;
    assert_eq!(engine.list_outdated_copies().await.unwrap(), 1);
    assert_eq!((found_on(10).await, found_on(20).await), (1, 0));
}

/// What `core/search_by_day` proves, with random copies of a few events on a few days.
#[tokio::test]
async fn a_query_about_some_days_finds_what_one_about_all_finds() {
    for seed in 0..4 {
        let mut random = fastrand::Rng::with_seed(seed);
        let place = LocalPlace::new();
        let here = place.open().await;
        let engine = engine(&here, FakeDecisionProgram::default());
        let sql = "SELECT event_id, raw_object_id, promotion_seq, event_time FROM events_current ORDER BY ALL";
        let rows = async |request: QueryRequest| {
            let query_id = engine.run(&request).await.unwrap();
            finish(&engine, &query_id).await;
            engine.results(&query_id, None).await.unwrap().rows
        };
        // The second time, copies go away and come back, so the list has to lose some too.
        for _ in 0..2 {
            for raw in 0..5 {
                let copy = |random: &mut fastrand::Rng| {
                    let (id, day) = (random.u32(0..6), random.u32(1..4));
                    event(&format!("e{id}"), &format!("raw{raw}"), day, "x")
                };
                let mut rows: Vec<Value> =
                    (0..random.u32(0..4)).map(|_| copy(&mut random)).collect();
                let version = random.u32(1..4);
                for row in &mut rows {
                    row["promotion_seq"] = json!(version);
                }
                // One record gives one event with one time, even if it is twice in the raw object.
                rows.sort_by_key(|row| row["event_id"].to_string());
                rows.dedup_by_key(|row| row["event_id"].clone());
                rows.extend(rows.first().cloned());
                here.commit(replacing(&format!("raw{raw}"), events_commit(rows)))
                    .await;
            }
            engine.list_outdated_copies().await.unwrap();
            assert_eq!(engine.list_outdated_copies().await.unwrap(), 0);
            let everything = rows(request(sql)).await;
            for (first, last) in [(1, 1), (2, 2), (3, 3), (1, 2), (2, 3), (1, 3)] {
                let days: Vec<String> = (first..=last)
                    .map(|day| format!("2026-01-{day:02}"))
                    .collect();
                let is_there =
                    |row: &&Vec<Value>| days.contains(&row[3].as_str().unwrap()[..10].to_owned());
                let expected: Vec<_> = everything.iter().filter(is_there).cloned().collect();
                assert_eq!(
                    rows(about_days(first, last, sql)).await,
                    expected,
                    "{seed}: {days:?}"
                );
            }
        }
    }
}

/// Each part is merged and indexed by itself, and a query reads all of them.
#[tokio::test]
async fn a_query_finds_the_rows_of_all_parts() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let later_part = PartNumber::try_from(3).unwrap();
    for number in 0..10 {
        let id = format!("first-{number}");
        here.commit(events_commit(vec![event(&id, &id, 15, "first")]))
            .await;
        let id = format!("later-{number}");
        let commit = events_commit(vec![event(&id, &id, 15, "later")]);
        let table = TablePart {
            table: TableName::Events,
            part: later_part,
        };
        here.commit(Commit { table, ..commit }).await;
    }
    let tidying = here.tidying_of(later_part);
    assert_eq!(tidying.tidy().await.merged, 10);
    assert_eq!(here.file_count(TableName::Events).await, 11);
    assert_eq!(tidying.tidy().await.indexed, 1);
    assert_eq!(here.file_count(TableName::ValueIndex).await, 1);

    let engine = engine_with_index(&here);
    let count = async |ip: Option<&str>| {
        let request = QueryRequest {
            having: ip.map_or(Vec::new(), having),
            ..request("SELECT event_id FROM events_current")
        };
        let query_id = engine.run(&request).await.unwrap();
        finish(&engine, &query_id).await;
        let rows = engine.results(&query_id, None).await.unwrap().rows.len();
        (rows, engine.estimate(&request).await.unwrap().scanned_bytes)
    };
    let (rows, all_bytes) = count(None).await;
    assert_eq!(rows, 20);
    // The first part has no index yet, so its files are read for nothing.
    assert_eq!(count(Some("later")).await, (10, all_bytes));
    let (rows, bytes) = count(Some("first")).await;
    assert_eq!(rows, 10);
    assert!(bytes < all_bytes, "{bytes} of {all_bytes}");
}

fn engine_with_index(here: &TestTables) -> DuckDbEngine {
    let route =
        ProgramClient::<QueryRoute>::of_decision(&built_programs(), Duration::from_secs(30));
    DuckDbEngine::new(
        settings(),
        here.tables.clone(),
        Arc::new(route),
        never_shared(),
    )
}

/// The query alone may read nothing but the copies, so it finds what the searchers found.
#[tokio::test]
async fn searchers_share_a_large_search() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for file in 0..3 {
        let rows = ["wanted", "other"].map(|ip| event(&format!("{file}-{ip}"), "raw", 15, ip));
        here.commit(events_commit(rows.to_vec())).await;
    }
    // Two copies of an event, of which only the newer one counts.
    here.commit(events_commit(vec![event(
        "0-wanted", "raw-2", 15, "wanted",
    )]))
    .await;
    let tasks = Arc::new(MemoryQueue::default());
    let shared = SharedSearches {
        tasks: tasks.clone(),
        least_bytes: 1,
        ..never_shared()
    };
    let alone = engine(&here, FakeDecisionProgram::default());
    let engine = DuckDbEngine::new(
        settings(),
        here.tables.clone(),
        Arc::new(FakeDecisionProgram::default()),
        shared,
    );
    let searcher = Searcher {
        files: here.rows.files.clone(),
        clock: Arc::new(SystemClock),
    };
    let sql = "SELECT * FROM events_current ORDER BY event_id";
    for (ip, events) in [("wanted", 3), ("nobody", 0)] {
        let request = QueryRequest {
            having: having(ip),
            ..request(sql)
        };
        let query_id = engine.run(&request).await.unwrap();
        while tasks.waiting() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(matches!(
            engine.status(&query_id).await.unwrap(),
            QueryStatus::Running
        ));
        // Every message can come twice.
        for body in tasks.waiting_bodies() {
            tasks.send(&body).await.unwrap();
        }
        while tasks.waiting() > 0 {
            tasks.deliver(&searcher, 1).await.unwrap();
        }
        assert!(tasks.dead_letters().is_empty());
        finish(&engine, &query_id).await;
        let shared = engine.results(&query_id, None).await.unwrap();
        assert_eq!(shared.rows.len(), events);

        let query_id = alone.run(&request).await.unwrap();
        finish(&alone, &query_id).await;
        assert_eq!(alone.results(&query_id, None).await.unwrap(), shared);
    }
}

#[tokio::test]
async fn nobody_works_on_a_search_that_is_over() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let searcher = Searcher {
        files: here.rows.files.clone(),
        clock: Arc::new(SystemClock),
    };
    let task = SearchTask {
        schema_version: serde_json::from_value(json!(1)).unwrap(),
        search: "over".parse().unwrap(),
        number: 0,
        until: Timestamp::from_unix_ms(0).unwrap(),
        having: having("anybody"),
        files: Vec::new(),
    };
    let tasks = MemoryQueue::default();
    tasks
        .send(&serde_json::to_string(&task).unwrap())
        .await
        .unwrap();
    tasks.deliver(&searcher, 1).await.unwrap();
    assert_eq!(tasks.waiting(), 0);
    let written = searcher.files.blobs.list("tmp/", None, 10).await.unwrap();
    assert!(written.paths.is_empty());
}

#[tokio::test]
async fn a_shared_search_is_done_only_after_its_last_part() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let files = &here.rows.files;
    let events = definition(TablePart::first_of(TableName::Events));
    let schema = Schema::new(&events.columns);
    let mut finished = Vec::new();
    for file in 0..4 {
        let rows = [event(&file.to_string(), "raw", 15, "wanted")];
        let rows = vec![rows_from_json(&schema, &rows).unwrap()];
        finished.extend(files.write_rows(&events, "events", rows).await.unwrap());
    }
    let tasks = Arc::new(MemoryQueue::default());
    let searches = SharedSearches {
        tasks: tasks.clone(),
        ..never_shared()
    };
    let searcher = Searcher {
        files: files.clone(),
        clock: Arc::new(SystemClock),
    };
    let search = searches.start(&finished, &having("wanted")).await.unwrap();
    assert_eq!(tasks.waiting(), 4);
    while tasks.waiting() > 0 {
        assert_eq!(search.copies(files).await.unwrap(), None);
        tasks.deliver(&searcher, 1).await.unwrap();
    }
    assert_eq!(search.copies(files).await.unwrap().unwrap().len(), 4);
}
