use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use decision_programs::{ProgramClient, built_programs};
use serde_json::{Value, json};
use siem_contracts::decisions::{Committing, StageProgram};
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::testing::{FaultTiming, Faulty, MemoryQueue};
use siem_contracts::{BatchCommitted, ErrorKind, StageStat, TableName};
use storage::testing::MemoryTables;
use storage::{AppendCommitter, EventCommitter, FailureCommitter};

struct Storage {
    tables: Arc<Faulty<MemoryTables>>,
    queues: Queues,
    events: EventCommitter,
}

#[derive(Default)]
struct Queues {
    committed: Arc<MemoryQueue>,
    stored: Arc<MemoryQueue>,
    failures: Arc<MemoryQueue>,
}

impl Storage {
    fn new() -> Self {
        let tables = Arc::new(Faulty::new(Arc::new(MemoryTables::default())));
        let queues = Queues::default();
        Self {
            events: event_committer(&tables, &queues, &built_programs()),
            tables,
            queues,
        }
    }

    /// It remembers nothing of the others.
    fn new_event_committer(&self) -> EventCommitter {
        event_committer(&self.tables, &self.queues, &built_programs())
    }

    async fn commit(&self, bodies: &[Value]) -> Disposition {
        self.events.handle(&messages(bodies)).await
    }

    fn visible(&self) -> Vec<String> {
        self.files_of(TableName::Events)
    }

    fn visible_failures(&self) -> Vec<String> {
        self.files_of(TableName::ParseFailures)
    }

    fn files_of(&self, table: TableName) -> Vec<String> {
        let files = self.tables.inner().files(table);
        files.iter().map(|file| file.path.to_string()).collect()
    }

    /// The raw objects that later stages heard of, with the snapshot that holds them.
    async fn announced(&self) -> Vec<(String, String)> {
        let heard = Heard::default();
        self.queues.committed.deliver(&heard, 100).await.unwrap();
        heard.0.into_inner().unwrap()
    }
}

#[derive(Default)]
struct Heard(std::sync::Mutex<Vec<(String, String)>>);

#[async_trait::async_trait]
impl Handler for Heard {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        for message in messages {
            let committed: BatchCommitted = serde_json::from_str(&message.body).unwrap();
            let heard = (
                committed.raw_object_id.to_string(),
                committed.snapshot_id.to_string(),
            );
            self.0.lock().unwrap().push(heard);
        }
        Disposition {
            succeeded: ids(messages),
            ..Disposition::default()
        }
    }
}

fn event_committer(
    tables: &Arc<Faulty<MemoryTables>>,
    queues: &Queues,
    programs: &Path,
) -> EventCommitter {
    EventCommitter::new(
        tables.clone(),
        program_in(programs),
        queues.committed.clone(),
        queues.stored.clone(),
        queues.failures.clone(),
    )
}

fn program_in(folder: &Path) -> Arc<dyn StageProgram<Committing>> {
    Arc::new(ProgramClient::of_stage(folder, Duration::from_secs(20)))
}

fn batch(raw_object: &str, parser: &str, promotion_seq: u64) -> Value {
    json!({
        "schema_version": 1,
        "trace_id": "00000000000000000000000000000001",
        "source_id": "syslog",
        "raw_object_id": raw_object,
        "raw_object_path": format!("raw/syslog/{raw_object}.zst"),
        "parser_id": parser,
        "promotion_seq": promotion_seq,
        "staged_path": path(raw_object, promotion_seq),
        "failures_path": failures_path(raw_object, promotion_seq),
        "event_count": 1,
        "failure_count": 0,
        "record_states": "p",
    })
}

fn path(raw_object: &str, promotion_seq: u64) -> String {
    format!("staged/events/{raw_object}/{promotion_seq}.parquet")
}

fn failures_path(raw_object: &str, promotion_seq: u64) -> String {
    format!("staged/parse_failures/{raw_object}/{promotion_seq}.parquet")
}

fn stat(stat_id: &str) -> Value {
    json!({
        "schema_version": 1,
        "trace_id": "00000000000000000000000000000001",
        "stat_id": stat_id,
        "stage": "parse",
        "source_id": "syslog",
        "window": { "start": "2026-01-15T10:00:00.000Z", "end": "2026-01-15T10:05:00.000Z" },
        "records_in": 1, "records_out": 1, "failures": 0, "skipped": 0, "bytes": 1,
    })
}

fn messages(bodies: &[Value]) -> Vec<Message> {
    let to_message = |(index, body): (usize, &Value)| Message {
        message_id: index.to_string(),
        body: body.to_string(),
        attempt: 1,
    };
    bodies.iter().enumerate().map(to_message).collect()
}

fn ids(messages: &[Message]) -> Vec<String> {
    messages.iter().map(|m| m.message_id.clone()).collect()
}

#[tokio::test]
async fn a_repeated_batch_is_stored_once_and_announced_again() {
    let storage = Storage::new();
    for _ in 0..2 {
        let result = storage
            .commit(&[batch("a", "p", 1), batch("a", "p", 1)])
            .await;
        assert_eq!(result.succeeded, ["0", "1"]);
    }
    assert_eq!(storage.visible(), [path("a", 1)]);
    let announced = storage.announced().await;
    assert!(
        announced
            .iter()
            .all(|heard| *heard == ("a".into(), "1".into()))
    );
    assert_eq!(announced.len(), 4);
}

#[tokio::test]
async fn the_newest_parser_wins_in_any_order() {
    for order in [[1, 2, 3], [3, 2, 1], [2, 3, 1]] {
        let batches = order.map(|seq| batch("a", &format!("p{seq}"), seq));
        let together = Storage::new();
        let result = together.commit(&batches).await;
        assert_eq!(result.succeeded.len(), 3, "{order:?}");
        assert_eq!(together.visible(), [path("a", 3)], "{order:?}");

        let apart = Storage::new();
        for batch in batches {
            apart.commit(&[batch]).await;
        }
        assert_eq!(apart.visible(), [path("a", 3)], "{order:?}");
    }
}

#[tokio::test]
async fn a_commit_that_landed_despite_an_error_counts() {
    let storage = Storage::new();
    let faults = &storage.tables.faults;
    faults.fail_next("tables.commit", ErrorKind::Retryable, FaultTiming::After);
    assert_eq!(storage.commit(&[batch("a", "p", 1)]).await.succeeded, ["0"]);
    assert_eq!(storage.visible(), [path("a", 1)]);
    assert_eq!(storage.announced().await, [("a".into(), "1".into())]);
}

#[tokio::test]
async fn a_commit_that_did_not_land_is_tried_again() {
    let storage = Storage::new();
    let faults = &storage.tables.faults;
    faults.fail_next("tables.commit", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(storage.commit(&[batch("a", "p", 1)]).await.retry, ["0"]);
    assert!(storage.announced().await.is_empty());

    assert_eq!(storage.commit(&[batch("a", "p", 1)]).await.succeeded, ["0"]);
    assert_eq!(storage.visible(), [path("a", 1)]);
}

#[tokio::test]
async fn a_batch_is_not_finished_before_it_is_announced() {
    let storage = Storage::new();
    let faults = &storage.queues.committed.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    assert_eq!(storage.commit(&[batch("a", "p", 1)]).await.retry, ["0"]);

    let restarted = storage.new_event_committer();
    let result = restarted.handle(&messages(&[batch("a", "p", 1)])).await;
    assert_eq!(result.succeeded, ["0"]);
    assert_eq!(storage.announced().await, [("a".into(), "1".into())]);
    assert_eq!(storage.visible(), [path("a", 1)]);
}

#[tokio::test]
async fn two_committers_do_not_store_a_batch_twice() {
    let storage = Storage::new();
    let other = storage.new_event_committer();
    storage.commit(&[batch("a", "p", 1)]).await;
    other.handle(&messages(&[batch("b", "p", 1)])).await;
    let result = storage
        .commit(&[batch("b", "p", 1), batch("c", "p", 1)])
        .await;
    assert_eq!(result.succeeded, ["0", "1"]);
    assert_eq!(
        storage.visible(),
        [path("a", 1), path("b", 1), path("c", 1)]
    );
}

#[tokio::test]
async fn one_batch_that_cannot_be_committed_does_not_hold_back_the_others() {
    let storage = Storage::new();
    let faults = &storage.tables.faults;
    // First for all of them, then for the first one alone.
    for _ in 0..2 {
        faults.fail_next("tables.commit", ErrorKind::Permanent, FaultTiming::Before);
    }
    let result = storage
        .commit(&[batch("a", "p", 1), batch("b", "p", 1)])
        .await;
    assert_eq!(
        (result.retry, result.succeeded),
        (vec!["0".into()], vec!["1".into()])
    );
    assert_eq!(storage.visible(), [path("b", 1)]);
}

#[tokio::test]
async fn a_newer_version_that_cannot_be_committed_does_not_hold_back_an_older_one() {
    let storage = Storage::new();
    let faults = &storage.tables.faults;
    // First together, then alone.
    for _ in 0..2 {
        faults.fail_next("tables.commit", ErrorKind::Permanent, FaultTiming::Before);
    }
    let result = storage
        .commit(&[batch("a", "q", 2), batch("a", "p", 1)])
        .await;
    assert_eq!(
        (result.retry, result.succeeded),
        (vec!["0".into()], vec!["1".into()])
    );
    assert_eq!(storage.visible(), [path("a", 1)]);
}

#[tokio::test]
async fn two_parsers_with_one_number_change_nothing() {
    let storage = Storage::new();
    storage.commit(&[batch("a", "p", 1)]).await;
    let result = storage
        .commit(&[batch("a", "q", 1), batch("b", "p", 1)])
        .await;
    assert_eq!(
        (result.retry, result.succeeded),
        (vec!["0".into()], vec!["1".into()])
    );
    assert_eq!(storage.visible(), [path("a", 1), path("b", 1)]);
}

#[tokio::test]
async fn nothing_is_committed_while_the_program_is_down() {
    let storage = Storage::new();
    let events = event_committer(&storage.tables, &storage.queues, Path::new("/nowhere"));
    let result = events.handle(&messages(&[batch("a", "p", 1)])).await;
    assert_eq!(result.retry, ["0"]);
    assert!(storage.visible().is_empty());
}

/// The marker notes a record as parsed because of it, so it must be about what the table has.
#[tokio::test]
async fn parsers_get_back_what_is_stored_and_nothing_else() {
    let storage = Storage::new();
    storage.commit(&[batch("a", "q", 2)]).await;
    storage.commit(&[batch("a", "p", 1)]).await;
    let stored = Bodies::default();
    storage.queues.stored.deliver(&stored, 100).await.unwrap();
    assert_eq!(*stored.0.lock().unwrap(), [batch("a", "q", 2)]);
}

#[derive(Default)]
struct Bodies(std::sync::Mutex<Vec<Value>>);

#[async_trait::async_trait]
impl Handler for Bodies {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let bodies = messages.iter().map(|it| serde_json::from_str(&it.body));
        self.0.lock().unwrap().extend(bodies.map(Result::unwrap));
        Disposition {
            succeeded: ids(messages),
            ..Disposition::default()
        }
    }
}

#[tokio::test]
async fn a_repeated_stat_is_counted_once() {
    let storage = Storage::new();
    let committer =
        || AppendCommitter::<StageStat>::new(storage.tables.clone(), program_in(&built_programs()));
    let bodies = [stat("1"), stat("2"), stat("1")];
    let first = committer().handle(&messages(&bodies)).await;
    assert_eq!(first.succeeded, ["0", "1", "2"]);
    let after_a_restart = committer().handle(&messages(&bodies)).await;
    assert_eq!(after_a_restart.succeeded, ["0", "1", "2"]);
    let rows = storage.tables.inner().rows(TableName::StageStats);
    assert_eq!(rows, [stat("1"), stat("2")]);
}

#[tokio::test]
async fn failures_of_an_older_parser_disappear_and_never_come_back() {
    let storage = Storage::new();
    let committer = || FailureCommitter::new(storage.tables.clone(), program_in(&built_programs()));
    let old = messages(&[batch("a", "p", 1), batch("b", "p", 1)]);
    let result = committer().handle(&old).await;
    assert_eq!(result.succeeded, ["0", "1"]);
    let newer = messages(&[batch("a", "q", 2), json!({})]);
    let result = committer().handle(&newer).await;
    assert_eq!(
        (result.succeeded, result.dead_letter),
        (vec!["0".into()], vec!["1".into()])
    );
    let expected = [failures_path("b", 1), failures_path("a", 2)];
    assert_eq!(storage.visible_failures(), expected);

    let late_again = committer().handle(&old).await;
    assert_eq!(late_again.succeeded, ["0", "1"]);
    assert_eq!(storage.visible_failures(), expected);
}

/// Otherwise the two tables could end with what different parsers made of a raw object.
#[tokio::test]
async fn failures_follow_the_events_and_never_without_them() {
    let storage = Storage::new();
    let committer = FailureCommitter::new(storage.tables.clone(), program_in(&built_programs()));
    let faults = &storage.tables.faults;
    faults.fail_next("tables.commit", ErrorKind::Retryable, FaultTiming::Before);
    storage.commit(&[batch("a", "p", 1)]).await;
    assert_eq!(storage.queues.failures.waiting(), 0);

    storage.commit(&[batch("a", "p", 1)]).await;
    storage
        .queues
        .failures
        .deliver(&committer, 100)
        .await
        .unwrap();
    assert_eq!(storage.visible_failures(), [failures_path("a", 1)]);

    let faults = &storage.queues.failures.faults;
    faults.fail_next("queue.send", ErrorKind::Retryable, FaultTiming::Before);
    let unsent = storage.commit(&[batch("a", "q", 2)]).await;
    assert_eq!(unsent.retry, ["0"]);
    storage.commit(&[batch("a", "q", 2)]).await;
    storage
        .queues
        .failures
        .deliver(&committer, 100)
        .await
        .unwrap();
    assert_eq!(storage.visible_failures(), [failures_path("a", 2)]);
}
