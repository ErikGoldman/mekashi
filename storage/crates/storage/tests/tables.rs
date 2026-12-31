//! What Storage does to its tables, with the proved programs. PyIceberg and DuckDB check the result.

#[path = "support/local.rs"]
mod local;
mod support;

use std::fs;
use std::path::Path;

use local::LocalPlace;
use serde_json::{Value, json};
use siem_contracts::{ErrorKind, TableName};
use storage::{Commit, CommittedFile, IndexUpdate, Tables};
use support::scenarios::{EVENTS, fill, indexed, items, merge, past, with_items};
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
    let file = here.stage("a/1", EVENTS, &[]).await;
    let commit = Commit {
        files: vec![file],
        ..empty_commit(EVENTS)
    };
    here.commit(with_items(vec![json!("a")], commit)).await;
    here.commit(events_commit(vec![event("1", "b", 15, "x")]))
        .await;
    here.commit(with_items(vec![json!("c")], empty_commit(EVENTS)))
        .await;
    assert_eq!(
        items(&past(&here.tables, None).await),
        [json!("a"), json!("c")]
    );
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
    assert_eq!(items(&past(&here.tables, None).await), numbers);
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
    let error = here
        .tables
        .commits_after(EVENTS, Some(&"17".try_into().unwrap()))
        .await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Permanent);
    // The table does not exist.
    let error = here
        .tables
        .commits_after(TableName::Signals, Some(&head))
        .await;
    assert_eq!(error.unwrap_err().kind, ErrorKind::Permanent);

    let staged = here.stage("b/1", EVENTS, &[event("2", "b", 15, "x")]).await;
    let missing = CommittedFile {
        path: "staged/b/missing".try_into().unwrap(),
        row_count: 1,
    };
    let miscounted = CommittedFile {
        row_count: 2,
        ..staged.clone()
    };
    for (wrong, kind) in [
        (missing, ErrorKind::NotFound),
        (miscounted, ErrorKind::Permanent),
    ] {
        let commit = Commit {
            base: Some(head.clone()),
            files: vec![staged.clone(), wrong],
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
    merge(&here).await;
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
async fn the_index_has_merged_files_and_is_merged_itself() {
    let place = LocalPlace::new();
    let here = place.open().await;
    for number in 0..10 {
        let ip = number.to_string();
        here.commit(events_commit(vec![event(&ip, &ip, 15, &ip)]))
            .await;
        here.tables.update_value_index().await.unwrap();
    }
    assert_eq!(merge(&here).await, 20);
    assert_eq!(here.file_count(TableName::ValueIndex).await, 1);
    let update = here.tables.update_value_index().await.unwrap();
    assert_eq!(
        update,
        IndexUpdate {
            added: 1,
            removed: 10
        }
    );
    let everybody: Vec<String> = (0..10).map(|ip| ip.to_string()).collect();
    assert_eq!(indexed(&place).await, [everybody]);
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
