//! What must hold wherever the tables are. The tests of the adapters for AWS run it too.

use std::collections::BTreeMap;
use std::sync::Arc;

use futures::future::join_all;
use serde_json::{Value, json};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{ErrorKind, SnapshotId, TableName};
use storage::{Commit, IcebergTables, ListedCommits, Tables, TidyPlan};

use super::{Place, TestTables, empty_commit, event, events_commit, field, replacing, sorted};

pub const EVENTS: TablePart = TablePart::first_of(TableName::Events);

/// Makes a test of each. `$place` makes a new place.
#[macro_export]
macro_rules! run_the_scenarios {
    ($place:expr) => {
        $crate::run_the_scenarios! { $place;
            a_commit_is_visible_and_records_its_items,
            a_replacement_removes_only_its_raw_object,
            a_forgotten_commit_keeps_its_rows,
            a_commit_on_an_old_snapshot_changes_nothing,
            both_libraries_can_continue_a_table_of_the_other,
            racing_workers_add_each_version_once_and_never_an_older_one,
            only_one_of_many_swaps_at_once_happens,
            workers_can_start_together_in_a_new_place,
            a_merge_keeps_every_row_and_the_days_apart,
            the_index_follows_the_files_of_the_events,
        }
    };
    ($place:expr; $($name:ident,)+) => {
        $(
            #[tokio::test(flavor = "multi_thread")]
            async fn $name() {
                $crate::support::scenarios::$name(&$place).await;
            }
        )+
    };
}

pub fn with_items(items: Vec<Value>, commit: Commit) -> Commit {
    Commit { items, ..commit }
}

pub async fn listed(tables: &IcebergTables) -> ListedCommits {
    tables.listed_commits(EVENTS).await.unwrap()
}

pub fn items(listed: &ListedCommits) -> Vec<Value> {
    let commits = listed.commits.iter();
    commits.flat_map(|commit| commit.items.clone()).collect()
}

const WORKERS: usize = 4;
const RAW_OBJECTS: [&str; 6] = ["r0", "r1", "r2", "r3", "r4", "r5"];
const VERSIONS: std::ops::RangeInclusive<u64> = 1..=4;

/// Does what the committer in `core/` does. Returns how often another worker was faster.
async fn commit_unless_newer(here: &TestTables, raw_object: &str, version: u64) -> usize {
    for conflicts in 0..1_000 {
        let listed = listed(&here.tables).await;
        let stored = items(&listed);
        let stored = stored.iter().filter(|item| item["key"] == raw_object);
        let newest = stored
            .filter_map(|item| item["version"].as_u64())
            .next_back();
        if newest.is_some_and(|newest| newest >= version) {
            return conflicts;
        }
        let name = format!("{raw_object}-{version}");
        let rows = vec![
            event(&name, raw_object, 15, "x"),
            event(&name, raw_object, 16, "x"),
        ];
        let commit = Commit {
            base: listed.head,
            ..with_items(
                vec![json!({"key": raw_object, "version": version})],
                events_commit(rows),
            )
        };
        let commit = match newest {
            Some(_) => replacing(raw_object, commit),
            None => commit,
        };
        match here.tables.commit(&commit).await {
            Ok(_) => return conflicts,
            Err(error) => assert!(
                matches!(error.kind, ErrorKind::Conflict | ErrorKind::Retryable),
                "{error}"
            ),
        }
    }
    panic!("it never got its turn")
}

/// Each commit has a copy of event `x`, so a query hides all but one of them.
pub async fn fill(here: &TestTables, count: usize) {
    for number in 0..count {
        let raw_object = format!("raw-{number}");
        let own = event(
            &format!("own-{number}"),
            &raw_object,
            16,
            &number.to_string(),
        );
        let rows = vec![event("x", &raw_object, 15, "x"), own];
        here.commit(with_items(vec![json!(number)], events_commit(rows)))
            .await;
    }
}

/// The addresses that the value index has for each file. All of them are of January 15.
pub async fn indexed(place: &dyn Place) -> Vec<Vec<String>> {
    let seen = place.read_with_others("value_index").await;
    let mut by_file = BTreeMap::<i64, Vec<String>>::new();
    for row in seen["rows"].as_array().unwrap() {
        assert!(
            row["day"].as_str().unwrap().starts_with("2026-01-15"),
            "{row}"
        );
        let values = by_file.entry(row["file_number"].as_i64().unwrap());
        let values = values.or_default();
        match row["data_file"].as_str() {
            Some(path) => {
                assert!(!path.starts_with("file://") && path.contains("/tables/siem/events/data/"));
            }
            None => values.push(row["value"].as_str().unwrap().to_owned()),
        }
    }
    let mut files: Vec<_> = by_file.into_values().collect();
    files.iter_mut().for_each(|values| values.sort());
    files.sort();
    files
}

pub async fn a_commit_is_visible_and_records_its_items(place: &dyn Place) {
    let here = place.open().await;
    assert_eq!(here.head(EVENTS).await, None);
    let rows = [event("1", "a", 15, "x"), event("2", "a", 16, "x")];
    let files = here.write("a", EVENTS, &rows).await;
    assert_eq!(files.files.len(), 2, "one for each day");
    assert_eq!(here.write("a", EVENTS, &rows).await, files);
    let commit = Commit {
        files: vec![files],
        ..empty_commit(EVENTS)
    };
    let first = here
        .commit(with_items(vec![json!({"key": "a"})], commit))
        .await;
    let commit = events_commit(vec![event("3", "b", 15, "x")]);
    let second = here
        .commit(with_items(vec![json!({"key": "b"})], commit))
        .await;

    // Somebody who starts now sees the same.
    let there = place.open().await;
    let both = listed(&there.tables).await;
    assert_eq!(items(&both), [json!({"key": "a"}), json!({"key": "b"})]);
    assert_eq!(both.head, Some(second.clone()));
    let snapshots = both.commits.iter().map(|commit| &commit.snapshot_id);
    assert!(snapshots.eq([&first, &second]));
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["1", "2", "3"]);
    let days: Vec<_> = seen["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| &file["day"])
        .collect();
    assert_eq!(days.len(), 3, "{days:?}");
}

pub async fn a_replacement_removes_only_its_raw_object(place: &dyn Place) {
    let here = place.open().await;
    // The rows of both raw objects are in one file.
    let both = vec![
        event("1", "a", 15, "x"),
        event("2", "b", 15, "x"),
        event("3", "a", 16, "x"),
        event("4", "c", 17, "x"),
    ];
    here.commit(events_commit(both)).await;
    here.commit(replacing(
        "a",
        events_commit(vec![event("5", "a", 15, "y")]),
    ))
    .await;
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["2", "4", "5"]);
    // An older snapshot still has the rows of its time.
    let rows: Vec<_> = seen["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|it| &it["rows"])
        .collect();
    assert_eq!(rows, [4, 3]);
    assert_eq!(seen["history"][1]["operation"], "overwrite");
    let summary = &seen["history"][1]["summary"];
    assert_eq!(summary["deleted-records"], "3");
    assert_eq!(summary["added-records"], "2");
    assert_eq!(summary["total-records"], "3");

    // Nothing has these rows any more.
    here.commit(replacing("a", empty_commit(EVENTS))).await;
    here.commit(replacing("a", empty_commit(EVENTS))).await;
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["2", "4"]);
}

pub async fn a_forgotten_commit_keeps_its_rows(place: &dyn Place) {
    let here = place.open().await;
    let mut snapshots: Vec<SnapshotId> = Vec::new();
    for (name, forgotten) in [("1", None), ("2", None), ("3", None), ("4", Some(1))] {
        let commit = Commit {
            forgotten: forgotten.map(|index: usize| snapshots[index].clone()),
            ..with_items(
                vec![json!(name)],
                events_commit(vec![event(name, name, 15, "x")]),
            )
        };
        snapshots.push(here.commit(commit).await);
    }
    assert_eq!(items(&listed(&here.tables).await), ["3", "4"]);
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["1", "2", "3", "4"]);
    let rows = seen["history"].as_array().unwrap().iter();
    assert!(
        rows.map(|snapshot| &snapshot["rows"])
            .eq(&[json!(3), json!(4)])
    );
}

pub async fn a_commit_on_an_old_snapshot_changes_nothing(place: &dyn Place) {
    let (here, there) = (place.open().await, place.open().await);
    let first = here
        .commit(events_commit(vec![event("1", "a", 15, "x")]))
        .await;
    there
        .commit(events_commit(vec![event("2", "b", 15, "x")]))
        .await;
    for base in [None, Some(first)] {
        let commit = Commit {
            base,
            ..replacing("a", events_commit(vec![event("3", "a", 15, "x")]))
        };
        let error = here.tables.commit(&commit).await.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
    }
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["1", "2"]);
}

/// The history goes from one library to the other and back, and each sees all of it.
pub async fn both_libraries_can_continue_a_table_of_the_other(place: &dyn Place) {
    let here = place.open().await;
    let rows = [event("1", "a", 15, "x"), event("2", "b", 16, "x")];
    let first = place
        .commit_as_before("events", &rows, &[json!(1)], &[])
        .await;
    let earlier = place.read_with_others("events").await;
    let commit = events_commit(vec![event("3", "a", 15, "y")]);
    let second = here
        .commit(with_items(vec![json!(2)], replacing("a", commit)))
        .await;
    assert_eq!(
        field(&place.read_with_others("events").await, "event_id"),
        ["2", "3"]
    );
    let rows = [event("4", "b", 17, "x")];
    place
        .commit_as_before("events", &rows, &[json!(3)], &["b"])
        .await;
    here.commit(with_items(
        vec![json!(4)],
        events_commit(vec![event("5", "c", 15, "x")]),
    ))
    .await;

    let all = listed(&here.tables).await;
    assert_eq!(items(&all), [json!(1), json!(2), json!(3), json!(4)]);
    assert_eq!(all.commits[0].snapshot_id, first);
    assert_eq!(all.commits[1].snapshot_id, second);
    let seen = place.read_with_others("events").await;
    assert_eq!(field(&seen, "event_id"), ["3", "4", "5"]);
    for unchanged in ["schema", "partition", "properties"] {
        assert_eq!(seen[unchanged], earlier[unchanged]);
    }
    assert_eq!(here.file_count(TableName::Events).await, 3);
}

pub async fn racing_workers_add_each_version_once_and_never_an_older_one(place: &dyn Place) {
    let workers = join_all((0..WORKERS).map(async |_| Arc::new(place.open().await))).await;
    let running = workers.into_iter().map(|here| {
        tokio::spawn(async move {
            let mut conflicts = 0;
            for version in VERSIONS {
                for raw_object in RAW_OBJECTS {
                    conflicts += commit_unless_newer(&here, raw_object, version).await;
                }
            }
            conflicts
        })
    });
    let conflicts = join_all(running).await.into_iter().map(Result::unwrap);
    assert!(conflicts.sum::<usize>() > 10, "the workers hardly met");

    let seen = place.read_with_others("events").await;
    let expected: Vec<String> = RAW_OBJECTS
        .iter()
        .flat_map(|raw_object| [format!("{raw_object}-4"), format!("{raw_object}-4")])
        .collect();
    assert_eq!(field(&seen, "event_id"), expected);
    let mut versions: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    for item in items(&listed(&place.open().await.tables).await) {
        let key = item["key"].as_str().unwrap().to_owned();
        versions
            .entry(key)
            .or_default()
            .push(item["version"].as_u64().unwrap());
    }
    for versions in versions.values() {
        assert!(
            versions.is_sorted_by(|one, next| one < next),
            "{versions:?}"
        );
    }
}

/// They all look at the table before the first of them changes it, so only the catalog can tell who is late.
pub async fn only_one_of_many_swaps_at_once_happens(place: &dyn Place) {
    place.open().await.commit(empty_commit(EVENTS)).await;
    let catalog = place.tables().await.catalog;
    for round in 0..10 {
        let old = catalog.metadata_location("events").await.unwrap().unwrap();
        let new: Vec<String> = (0..8).map(|by| format!("{round}-{by}")).collect();
        let swaps = new.iter().map(|new| catalog.swap("events", &old, new));
        let swaps = join_all(swaps).await;
        let winner = swaps.iter().position(Result::is_ok).unwrap();
        for error in swaps.into_iter().filter_map(Result::err) {
            assert_eq!(error.kind, ErrorKind::Conflict);
        }
        let now = catalog.metadata_location("events").await.unwrap();
        assert_eq!(now.as_ref(), Some(&new[winner]));
    }
}

/// Whoever is slower must not have a table of their own.
pub async fn workers_can_start_together_in_a_new_place(place: &dyn Place) {
    let workers = join_all((0..8).map(async |_| place.open().await)).await;
    let commits = workers.iter().enumerate().map(async |(number, here)| {
        let row = event(&number.to_string(), "a", 15, "x");
        here.tables.commit(&events_commit(vec![row])).await
    });
    let done = join_all(commits).await;
    assert_eq!(done.iter().filter(|commit| commit.is_ok()).count(), 1);
    for error in done.into_iter().filter_map(Result::err) {
        assert_eq!(error.kind, ErrorKind::Conflict);
    }
    assert_eq!(
        place.read_with_others("events").await["rows"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

pub async fn a_merge_keeps_every_row_and_the_days_apart(place: &dyn Place) {
    let here = place.open().await;
    fill(&here, 9).await;
    assert_eq!(here.tidying.tidy().await.merged, 0);
    fill(&here, 1).await;
    let before = place.read_with_others("events").await;
    let commits = listed(&here.tables).await.commits;
    assert_eq!(here.file_count(TableName::Events).await, 20);
    assert_eq!(here.tidying.tidy().await.merged, 20);
    assert_eq!(here.tidying.tidy().await.merged, 0);
    assert_eq!(here.file_count(TableName::Events).await, 2);
    let after = place.read_with_others("events").await;
    assert_eq!(sorted(&after["rows"]), sorted(&before["rows"]));
    assert_eq!(listed(&here.tables).await.commits, commits);
    // With two snapshots, a crash in between would lose the rows or have them twice.
    let history = after["history"].as_array().unwrap();
    assert_eq!(history.len(), 11, "one for both days");
    assert_eq!(history[10]["operation"], "replace");
    assert!(history[9..].iter().all(|snapshot| snapshot["rows"] == 20));
}

pub async fn the_index_follows_the_files_of_the_events(place: &dyn Place) {
    let here = place.open().await;
    let plan = |indexed, dropped| TidyPlan {
        merged: 0,
        indexed,
        dropped,
    };
    let tidy = async || here.tidying.tidy().await;
    assert_eq!(tidy().await, plan(0, 0));
    let rows = vec![
        event("1", "a", 15, "b"),
        event("2", "a", 15, "it's"),
        event("3", "a", 15, "b"),
    ];
    here.commit(events_commit(rows)).await;
    here.commit(events_commit(vec![event("4", "c", 15, "c")]))
        .await;
    assert_eq!(tidy().await, plan(2, 0));
    assert_eq!(indexed(place).await, [vec!["b", "it's"], vec!["c"]]);
    assert_eq!(tidy().await, plan(0, 0));

    let replace = async |raw_object, ip| {
        let rows = vec![event("1", raw_object, 15, ip)];
        here.commit(replacing(raw_object, events_commit(rows)))
            .await;
    };
    // What the index says about a file that is gone does no harm.
    replace("a", "d").await;
    assert_eq!(tidy().await, plan(1, 0));
    assert_eq!(
        indexed(place).await,
        [vec!["b", "it's"], vec!["c"], vec!["d"]]
    );
    replace("c", "e").await;
    assert_eq!(tidy().await, plan(1, 1));
    assert_eq!(indexed(place).await, [["d"], ["e"]]);
    assert_eq!(tidy().await, plan(0, 0));
}
