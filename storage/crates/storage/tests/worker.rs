//! Runs the real Python program. `make setup` installs it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use siem_contracts::decisions::{QueryRoute, RouteDecision};
use siem_contracts::interfaces::QueryEngine;
use siem_contracts::testing::FakeDecisionProgram;
use siem_contracts::{
    ErrorKind, Id, QueryPage, QueryRequest, QueryStatus, Result, SnapshotId, TableName,
};
use storage::{Commit, CommittedFile, DuckDbEngine, StorageWorker, Tables, WorkerSettings};
use tempfile::TempDir;

const ENDLESS: &str =
    "SELECT count(*) FROM range(1000000000) a, range(1000000000) b WHERE a.range * b.range % 7 = 3";

fn settings(folder: &Path) -> WorkerSettings {
    let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    WorkerSettings {
        program: repository.join(".venv/bin/storage-worker"),
        catalog: folder.join("iceberg"),
        blobs: folder.to_owned(),
        time_limit: Duration::from_secs(60),
    }
}

fn commit(base: Option<SnapshotId>, stat_id: &str) -> Commit {
    Commit {
        table: TableName::StageStats,
        base,
        files: Vec::new(),
        rows: vec![json!({
            "schema_version": 1,
            "trace_id": "00000000000000000000000000000001",
            "stat_id": stat_id,
            "stage": "parse",
            "source_id": "syslog",
            "window": { "start": "2026-01-15T10:00:00.000Z", "end": "2026-01-15T10:05:00.000Z" },
            "records_in": 3, "records_out": 2, "failures": 1, "skipped": 0, "bytes": 9,
        })],
        replaced_raw_objects: Vec::new(),
        items: vec![json!(stat_id)],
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

fn engine(folder: &Path, route: FakeDecisionProgram<QueryRoute>) -> DuckDbEngine {
    DuckDbEngine::new(settings(folder), Arc::new(route))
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
async fn a_new_worker_sees_what_an_earlier_one_committed() {
    let folder = TempDir::new().unwrap();
    let first = StorageWorker::new(settings(folder.path()));
    let snapshot = first.commit(&commit(None, "1")).await.unwrap();
    let second = StorageWorker::new(settings(folder.path()));
    let conflict = second.commit(&commit(None, "2")).await.unwrap_err();
    assert_eq!(conflict.kind, ErrorKind::Conflict);

    let past = second.commits_after(TableName::StageStats, None).await;
    let past = past.unwrap();
    assert_eq!(past.head, Some(snapshot.clone()));
    assert_eq!(past.commits[0].items, [json!("1")]);
    let engine = engine(folder.path(), FakeDecisionProgram::default());
    let sql = "SELECT sum(records_in)::BIGINT AS n FROM stage_stats";
    let rows = result(&engine, sql).await.unwrap().rows;
    assert_eq!(rows, [[json!(3)]]);
    second.commit(&commit(Some(snapshot), "2")).await.unwrap();
}

#[tokio::test]
async fn a_missing_file_is_not_found_and_the_worker_goes_on() {
    let folder = TempDir::new().unwrap();
    let worker = StorageWorker::new(settings(folder.path()));
    let missing = Commit {
        table: TableName::ParseFailures,
        files: vec![CommittedFile {
            path: "staged/parse_failures/a/b.parquet".try_into().unwrap(),
            row_count: 1,
        }],
        rows: Vec::new(),
        ..commit(None, "1")
    };
    let error = worker.commit(&missing).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::NotFound);
    worker.commit(&commit(None, "1")).await.unwrap();
}

#[tokio::test]
async fn a_worker_that_takes_too_long_is_replaced() {
    let folder = TempDir::new().unwrap();
    let impatient = StorageWorker::new(WorkerSettings {
        time_limit: Duration::from_millis(1),
        ..settings(folder.path())
    });
    let error = impatient.commit(&commit(None, "1")).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Retryable);
    let error = impatient.commit(&commit(None, "1")).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Retryable);
}

#[tokio::test]
async fn a_query_is_read_page_by_page() {
    let folder = TempDir::new().unwrap();
    let engine = engine(folder.path(), FakeDecisionProgram::default());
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
    let folder = TempDir::new().unwrap();
    let engine = engine(folder.path(), FakeDecisionProgram::default());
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

/// One file for each address.
async fn commit_events(worker: &StorageWorker, addresses: &[&str]) {
    let mut base = None;
    for address in addresses {
        let event = json!({
            "schema_version": 1, "trace_id": "t", "event_id": address, "record_id": "r", "position": 0,
            "raw_object_id": "raw", "source_id": "syslog", "parser_id": "p", "promotion_seq": 1,
            "event_time": "2026-01-15T10:00:00.000Z", "ocsf": "{}", "unmapped": "{}",
            "entities": [{ "type": "ip", "value": address }],
        });
        let commit = Commit {
            table: TableName::Events,
            rows: vec![event],
            ..commit(base, address)
        };
        base = Some(worker.commit(&commit).await.unwrap());
    }
}

/// The index is right, so whatever the program answers must be obeyed, and no answer must not hide an event.
#[tokio::test]
async fn a_query_about_an_entity_reads_the_files_that_the_program_chose() {
    let folder = TempDir::new().unwrap();
    let worker = StorageWorker::new(settings(folder.path()));
    commit_events(&worker, &["10.0.0.1", "10.0.0.2"]).await;
    let update = worker.update_value_index().await.unwrap();
    assert_eq!((update.added, update.removed), (2, 0));

    let about = QueryRequest {
        about: Some(serde_json::from_value(json!({ "type": "ip", "value": "10.0.0.1" })).unwrap()),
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
        let engine = engine(folder.path(), route);
        let query_id = engine.run(&about).await.unwrap();
        finish(&engine, &query_id).await;
        let rows = engine.results(&query_id, None).await.unwrap().rows;
        assert_eq!(rows.len(), found, "{reads:?}");
    }
}
