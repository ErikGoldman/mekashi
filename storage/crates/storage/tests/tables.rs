//! What Storage does to its tables, with the proved programs. PyIceberg and DuckDB check the result.

#[path = "support/local.rs"]
mod local;
mod support;

use std::fs;
use std::path::Path;

use local::LocalPlace;
use serde_json::{Value, json};
use siem_contracts::interfaces::{Handler, Message, Queue};
use siem_contracts::{ErrorKind, FinishedFile, TableName};
use storage::{Commit, CommittedFiles, Tables};
use support::scenarios::{EVENTS, fill, indexed, items, listed, with_items};
use support::{Place, empty_commit, event, events_commit, field, replacing, repository, sorted};

run_the_scenarios!(LocalPlace::new());

fn is_time(text: &str) -> bool {
    text.len() == "2026-01-15T10:00:00.000Z".len() && text.ends_with('Z') && text.starts_with("20")
}

/// As another library gives a row back: with the ends of a window, exact times, and a null where nothing was.
fn as_stored(record: &Value, columns: &serde_json::Map<String, Value>) -> Value {
    let mut fields = record.as_object().unwrap().clone();
    if let Some(window) = fields.remove("window") {
        fields.insert("window_start".to_owned(), window["start"].clone());
        fields.insert("window_end".to_owned(), window["end"].clone());
    }
    let fields = columns.keys().map(|name| {
        let value = match fields.get(name) {
            Some(Value::String(text)) if is_time(text) => json!(text.replace('Z', "000+00:00")),
            Some(value) => value.clone(),
            None => Value::Null,
        };
        (name.clone(), value)
    });
    Value::Object(fields.collect())
}

fn records(file: &str) -> Vec<Value> {
    let file = repository().join("contracts/fixtures").join(file);
    let read: Value = serde_json::from_str(&fs::read_to_string(file).unwrap()).unwrap();
    let records = read.get("valid").unwrap_or(&read);
    records.as_array().unwrap().clone()
}

#[tokio::test]
async fn a_batch_without_rows_is_recorded_too() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let file = here.write("a", EVENTS, &[]).await;
    let commit = Commit {
        files: vec![file],
        ..empty_commit(EVENTS)
    };
    here.commit(with_items(vec![json!("a")], commit)).await;
    here.commit(events_commit(vec![event("1", "b", 15, "x")]))
        .await;
    here.commit(with_items(vec![json!("c")], empty_commit(EVENTS)))
        .await;
    assert_eq!(items(&listed(&here.tables).await), [json!("a"), json!("c")]);
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["1"]);
    assert_eq!(seen["history"].as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn outdated_metadata_goes_away_and_no_commit_is_forgotten() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for number in 0..30 {
        here.commit(with_items(vec![json!(number)], empty_commit(EVENTS)))
            .await;
    }
    let metadata = fs::read_dir(place.folder().join("tables/siem/events/metadata")).unwrap();
    let names = metadata.map(|file| file.unwrap().file_name().into_string().unwrap());
    // The current one and those in the setting of the table.
    assert_eq!(
        names
            .filter(|name| name.ends_with(".metadata.json"))
            .count(),
        21
    );
    let numbers: Vec<_> = (0..30).map(|number| json!(number)).collect();
    assert_eq!(items(&listed(&here.tables).await), numbers);
    let seen = place.read_with_others("events").await;
    assert_eq!(seen["history"].as_array().unwrap().len(), 30);
}

#[tokio::test]
async fn a_wrong_request_changes_nothing() {
    let place = LocalPlace::new();
    let here = place.open().await;
    let head = here
        .commit(events_commit(vec![event("1", "a", 15, "x")]))
        .await;
    let good = here.write("b", EVENTS, &[event("2", "b", 15, "x")]).await;
    let with = |file: FinishedFile| CommittedFiles {
        files: vec![file],
        ..good.clone()
    };
    let missing = with(FinishedFile {
        path: "tables/siem/events/data/missing.parquet"
            .try_into()
            .unwrap(),
        ..good.files[0].clone()
    });
    let miscounted = CommittedFiles {
        row_count: 2,
        ..good.clone()
    };
    for (wrong, kind) in [
        (missing, ErrorKind::NotFound),
        (miscounted, ErrorKind::Permanent),
    ] {
        let commit = Commit {
            base: Some(head.clone()),
            files: vec![good.clone(), wrong],
            ..empty_commit(EVENTS)
        };
        assert_eq!(here.tables.commit(&commit).await.unwrap_err().kind, kind);
    }
    let mut incomplete = event("3", "c", 15, "x");
    incomplete["ocsf"] = Value::Null;
    let commit = Commit {
        base: Some(head),
        ..events_commit(vec![incomplete])
    };
    let error = here.tables.commit(&commit).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Permanent);
    assert_eq!(
        field(&place.read_with_others("events").await, "event_id"),
        ["1"]
    );
}

#[tokio::test]
async fn every_kind_of_record_comes_back_as_it_was() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for (table, name, file) in [
        (
            TableName::StageStats,
            "stage_stats",
            "records/StageStat.json",
        ),
        (
            TableName::GroupReviews,
            "group_reviews",
            "records/GroupReview.json",
        ),
        (
            TableName::CaseHistory,
            "case_history",
            "records/CaseHistory.json",
        ),
        (TableName::CostLog, "cost_log", "records/CostLogEntry.json"),
        (TableName::Signals, "signals", "golden/syslog/signals.json"),
        (
            TableName::SignalEntities,
            "signal_entities",
            "golden/syslog/signal_entities.json",
        ),
    ] {
        let rows = records(file);
        let commit = Commit {
            rows: rows.clone(),
            ..empty_commit(table)
        };
        here.commit(commit).await;
        let seen = place.read_with_others(name).await;
        let columns = seen["rows"][0].as_object().unwrap();
        let expected: Vec<Value> = rows.iter().map(|row| as_stored(row, columns)).collect();
        assert_eq!(sorted(&seen["rows"]), sorted(&json!(expected)), "{name}");
    }
}

/// So a table can be read the same way whoever created it.
#[tokio::test]
async fn both_libraries_create_the_same_tables() {
    let (old, new) = (LocalPlace::new(), LocalPlace::new());
    let here = new.open().await;
    let failure = records("records/ParseFailure.json").remove(0);
    let change = records("records/CaseHistory.json").remove(1);
    for (table, name, row) in [
        (EVENTS, "events", event("1", "a", 15, "x")),
        (TableName::ParseFailures, "parse_failures", failure),
        (TableName::CaseHistory, "case_history", change),
    ] {
        old.commit_as_before(name, std::slice::from_ref(&row), &[], &[])
            .await;
        let commit = Commit {
            rows: vec![row],
            ..empty_commit(table)
        };
        here.commit(commit).await;
        let (old, new) = (
            old.read_with_others(name).await,
            new.read_with_others(name).await,
        );
        for same in ["rows", "schema", "partition", "properties"] {
            assert_eq!(old[same], new[same], "{name}");
        }
        let (old, new) = (&old["files"][0], &new["files"][0]);
        for same in ["rows", "day", "lowest", "highest"] {
            assert_eq!(old[same], new[same], "{name}: {same}");
        }
        // PyIceberg also counts the nulls in lists.
        let mut nulls = old["nulls"].as_object().unwrap().clone();
        nulls.retain(|column, _| !column.contains('.'));
        assert_eq!(new["nulls"], json!(nulls), "{name}");
    }
}

#[tokio::test]
async fn a_merge_and_a_commit_do_not_undo_each_other() {
    let place = LocalPlace::new();
    let here = place.open().await;
    fill(&here, 10).await;
    let old = here.head(EVENTS).await;
    here.tidying.tidy().await;
    let late = Commit {
        base: old,
        ..events_commit(vec![event("late", "late", 15, "x")])
    };
    let error = here.tables.commit(&late).await.unwrap_err();
    assert_eq!(error.kind, ErrorKind::Conflict);
    here.commit(replacing("raw-3", empty_commit(EVENTS))).await;
    let seen = place.read_with_others("events").await;
    let raw_objects = field(&seen, "raw_object_id");
    assert_eq!(raw_objects.len(), 18);
    assert!(!raw_objects.contains(&"raw-3".to_owned()));
}

#[tokio::test]
async fn the_index_has_merged_files() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for number in 0..10 {
        let ip = number.to_string();
        here.commit(events_commit(vec![event(&ip, &ip, 15, &ip)]))
            .await;
        here.tidying.tidy().await;
    }
    // The ten files of events are one now, so those of the index that were about them go away.
    let plan = here.tidying.tidy().await;
    assert_eq!((plan.dropped, plan.indexed), (9, 1));
    assert_eq!(here.file_count(TableName::ValueIndex).await, 1);
    let everybody: Vec<String> = (0..10).map(|ip| ip.to_string()).collect();
    assert_eq!(indexed(&place).await, [everybody]);
}

/// The queues can bring a message twice, and late.
#[tokio::test]
async fn work_that_comes_again_or_too_late_changes_nothing() {
    let place = LocalPlace::new();
    let here = place.open().await;
    fill(&here, 10).await;
    here.tidying.planner.plan().await.unwrap();
    // Nobody else gets the same files.
    let again = here.tidying.planner.plan().await.unwrap();
    assert_eq!((again.merged, again.indexed), (0, 0));
    here.commit(replacing("raw-3", empty_commit(EVENTS))).await;
    here.tidying.work().await;
    // Another planner knows nothing of the first.
    let there = place.open().await;
    there.tidying.planner.plan().await.unwrap();
    let tasks = there.tidying.tasks.waiting_bodies();
    for _ in 0..2 {
        for task in &tasks {
            there.tidying.tasks.send(task).await.unwrap();
        }
        there.tidying.work().await;
    }
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "raw_object_id").len(), 18);
}

/// A merge that is too large ends its process, so nobody is there to give up afterwards.
#[tokio::test]
async fn work_that_never_succeeds_is_not_begun_again() {
    let place = LocalPlace::new();
    let here = place.open().await;
    fill(&here, 10).await;
    here.tidying.planner.plan().await.unwrap();
    let handle = async |attempt| {
        let message = Message {
            message_id: "1".to_owned(),
            body: here.tidying.tasks.waiting_bodies().remove(0),
            attempt,
        };
        here.tidying.worker.handle(&[message]).await
    };
    assert_eq!(handle(21).await.dead_letter, ["1"]);
    assert_eq!(here.tidying.tidied.waiting(), 0);
    assert_eq!(handle(20).await.succeeded, ["1"]);
}

#[tokio::test]
async fn sizes_are_those_of_the_files() {
    let place = LocalPlace::new();
    let here = place.open().await;
    fill(&here, 2).await;
    here.commit(empty_commit(TableName::Signals)).await;
    let sizes = here.tables.table_sizes().await.unwrap();
    let [events] = &sizes[..] else {
        panic!("{sizes:?}")
    };
    let seen = place.read_with_others("events").await;
    let files = seen["files"].as_array().unwrap();
    let bytes = files.iter().map(|file| {
        let path = file["path"]
            .as_str()
            .unwrap()
            .strip_prefix("file://")
            .unwrap();
        let bytes = fs::metadata(Path::new(path)).unwrap().len();
        assert_eq!(file["bytes"], bytes);
        bytes
    });
    assert_eq!((events.files, events.bytes), (4, bytes.sum()));
}
