use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use decision_programs::{ProgramClient, built_programs};
use futures::future::BoxFuture;
use serde_json::{Value, json};
use siem_contracts::decisions::{Committing, StageProgram};
use siem_contracts::interfaces::{
    Disposition, Handler, Kv, KvKey, KvPage, KvRecord, Message, Queue, SendFailure,
};
use siem_contracts::table_parts::{FIRST_PART, TablePart};
use siem_contracts::testing::{FaultTiming, Faulty, MemoryKv, MemoryQueue};
use siem_contracts::{
    BatchCommitted, ErrorKind, InterfaceError, StageStat, SystemClock, TableName, Timestamp,
};
use storage::testing::MemoryTables;
use storage::{AppendCommitter, EventCommitter, FailureCommitter, Stores, TableTurns, Tables};

struct Storage {
    tables: Arc<Faulty<MemoryTables>>,
    kv: Arc<MemoryKv>,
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
        let kv = Arc::new(MemoryKv::new(Arc::new(SystemClock)));
        let queues = Queues::default();
        let stores = Stores {
            tables: tables.clone(),
            kv: kv.clone(),
            turns: TableTurns::default(),
        };
        Self {
            events: event_committer(stores, &queues, &built_programs()),
            tables,
            kv,
            queues,
        }
    }

    /// It remembers nothing of the others.
    fn new_event_committer(&self) -> EventCommitter {
        event_committer(self.stores(), &self.queues, &built_programs())
    }

    fn stores(&self) -> Stores {
        Stores {
            tables: self.tables.clone(),
            kv: self.kv.clone(),
            turns: TableTurns::default(),
        }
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

const EVENTS: TablePart = TablePart::first_of(TableName::Events);

#[derive(Default)]
struct Heard(Mutex<Vec<(String, String)>>);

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

fn event_committer(stores: Stores, queues: &Queues, programs: &Path) -> EventCommitter {
    EventCommitter::new(
        stores,
        FIRST_PART,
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
        "newest_received_at": "2026-01-15T10:00:00.000Z",
        "raw_object_id": raw_object,
        "raw_object_path": format!("raw/syslog/{raw_object}.zst"),
        "table_part": 0,
        "parser_id": parser,
        "promotion_seq": promotion_seq,
        "event_files": [{ "path": path(raw_object, promotion_seq), "bytes": 1 }],
        "failure_files": [{ "path": failures_path(raw_object, promotion_seq), "bytes": 1 }],
        "event_count": 1,
        "failure_count": 0,
        "record_states": "p",
    })
}

fn path(raw_object: &str, promotion_seq: u64) -> String {
    format!("tables/siem/events/data/{raw_object}-{promotion_seq}.parquet")
}

fn failures_path(raw_object: &str, promotion_seq: u64) -> String {
    format!("tables/siem/parse_failures/data/{raw_object}-{promotion_seq}.parquet")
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

/// Nobody looks for the old rows where they are not, and a parser can find other times than the one before it.
#[tokio::test]
async fn a_newer_parser_replaces_what_the_older_one_put_on_other_days() {
    let storage = Storage::new();
    let of_day = |promotion_seq, day: &str| {
        let mut batch = batch("a", "p", promotion_seq);
        batch["event_files"][0]["day"] = json!(format!("2026-01-{day}T00:00:00.000Z"));
        batch
    };
    storage.commit(&[of_day(1, "14")]).await;
    // The table in memory refuses to look for them on any other day.
    storage.commit(&[of_day(2, "15")]).await;
    assert_eq!(storage.visible(), [path("a", 2)]);

    let mut without_events = of_day(3, "16");
    without_events["event_files"] = json!([]);
    storage.commit(&[without_events]).await;
    assert!(storage.visible().is_empty());
    storage.commit(&[of_day(4, "17")]).await;
    assert_eq!(storage.visible(), [path("a", 4)]);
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
    faults.fail_next(
        "queue.send_batch",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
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
    let events = event_committer(storage.stores(), &storage.queues, Path::new("/nowhere"));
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
struct Bodies(Mutex<Vec<Value>>);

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
        || AppendCommitter::<StageStat>::new(storage.stores(), program_in(&built_programs()));
    let bodies = [stat("1"), stat("2"), stat("1")];
    let first = committer().handle(&messages(&bodies)).await;
    assert_eq!(first.succeeded, ["0", "1", "2"]);
    let after_a_restart = committer().handle(&messages(&bodies)).await;
    assert_eq!(after_a_restart.succeeded, ["0", "1", "2"]);
    let rows = storage
        .tables
        .inner()
        .rows(TablePart::first_of(TableName::StageStats));
    assert_eq!(rows, [stat("1"), stat("2")]);
}

#[tokio::test]
async fn failures_of_an_older_parser_disappear_and_never_come_back() {
    let storage = Storage::new();
    let committer =
        || FailureCommitter::new(storage.stores(), FIRST_PART, program_in(&built_programs()));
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
    let committer =
        FailureCommitter::new(storage.stores(), FIRST_PART, program_in(&built_programs()));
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
    faults.fail_next(
        "queue.send_batch",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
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

/// More than a table lists.
const MANY: usize = 12;

#[tokio::test]
async fn a_batch_is_known_long_after_the_table_forgot_its_commit() {
    let storage = Storage::new();
    storage.commit(&[batch("a", "q", 2)]).await;
    for number in 0..MANY {
        storage
            .commit(&[batch(&format!("b{number}"), "p", 1)])
            .await;
    }
    let listed = storage.tables.listed_commits(EVENTS).await;
    assert_eq!(listed.unwrap().commits.len(), 5);
    let before = storage.visible();
    storage.announced().await;

    for committer in [&storage.events, &storage.new_event_committer()] {
        let again = messages(&[batch("a", "q", 2), batch("a", "p", 1)]);
        assert_eq!(committer.handle(&again).await.succeeded, ["0", "1"]);
        assert_eq!(storage.visible(), before);
        assert_eq!(storage.announced().await, [("a".into(), "1".into())]);
    }

    let newer = storage.commit(&[batch("a", "r", 3)]).await;
    assert_eq!(newer.succeeded, ["0"]);
    let visible = storage.visible();
    assert!(visible.contains(&path("a", 3)) && !visible.contains(&path("a", 2)));
}

/// The note about the older rows is there first.
#[tokio::test]
async fn a_note_always_names_the_newest_rows() {
    let storage = Storage::new();
    for promotion_seq in 1..=3 {
        storage.commit(&[batch("a", "p", promotion_seq)]).await;
        for number in 0..MANY {
            let other = format!("b{promotion_seq}-{number}");
            storage.commit(&[batch(&other, "p", 1)]).await;
        }
    }
    let before = storage.visible();
    for promotion_seq in 1..=3 {
        let late = storage.commit(&[batch("a", "p", promotion_seq)]).await;
        assert_eq!(late.succeeded, ["0"]);
        assert_eq!(storage.visible(), before);
    }
}

#[tokio::test]
async fn nothing_is_forgotten_without_a_note() {
    let storage = Storage::new();
    for number in 0..5 {
        storage
            .commit(&[batch(&format!("a{number}"), "p", 1)])
            .await;
    }
    let faults = &storage.kv.faults;
    faults.fail_next(
        "kv.put_if_absent",
        ErrorKind::Retryable,
        FaultTiming::Before,
    );
    assert_eq!(storage.commit(&[batch("b", "p", 1)]).await.retry, ["0"]);
    let listed = storage.tables.listed_commits(EVENTS).await;
    assert_eq!(listed.unwrap().commits.len(), 5);
    assert_eq!(storage.commit(&[batch("b", "p", 1)]).await.succeeded, ["0"]);
}

/// Refuses each message that names this raw object.
struct Refusing(&'static str);

#[async_trait::async_trait]
impl Queue for Refusing {
    async fn send(&self, _: &str) -> siem_contracts::Result<()> {
        unreachable!("announcements go together")
    }

    async fn send_batch(&self, bodies: &[String]) -> siem_contracts::Result<Vec<SendFailure>> {
        let refused = bodies.iter().enumerate();
        let refused = refused.filter(|(_, body)| body.contains(self.0));
        let failures = refused.map(|(index, _)| SendFailure {
            index,
            error: InterfaceError::new(ErrorKind::Permanent, "refused"),
        });
        Ok(failures.collect())
    }
}

#[tokio::test]
async fn one_announcement_that_fails_does_not_hold_back_the_others() {
    let storage = Storage::new();
    let committer = EventCommitter::new(
        storage.stores(),
        FIRST_PART,
        program_in(&built_programs()),
        storage.queues.committed.clone(),
        Arc::new(Refusing("bad")),
        storage.queues.failures.clone(),
    );
    let bodies = ["a", "bad", "c"].map(|raw_object| batch(raw_object, "p", 1));
    let result = committer.handle(&messages(&bodies)).await;
    assert_eq!(
        (result.succeeded, result.retry),
        (vec!["0".into(), "2".into()], vec!["1".into()])
    );
}

/// Another committer works right before the first call of this kind.
struct Interrupted {
    inner: Arc<MemoryKv>,
    call: &'static str,
    others: Mutex<Option<BoxFuture<'static, ()>>>,
}

impl Interrupted {
    async fn before(&self, call: &str) {
        if call == self.call {
            let others = self.others.lock().unwrap().take();
            if let Some(others) = others {
                others.await;
            }
        }
    }
}

#[async_trait::async_trait]
impl Kv for Interrupted {
    async fn get(&self, key: &KvKey) -> siem_contracts::Result<KvRecord> {
        self.inner.get(key).await
    }

    async fn put_if_absent(
        &self,
        key: &KvKey,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> siem_contracts::Result<String> {
        self.before("put_if_absent").await;
        self.inner.put_if_absent(key, value, expires_at).await
    }

    async fn compare_and_set(
        &self,
        key: &KvKey,
        expected_version: &str,
        value: &str,
        expires_at: Option<&Timestamp>,
    ) -> siem_contracts::Result<String> {
        let set = self
            .inner
            .compare_and_set(key, expected_version, value, expires_at);
        set.await
    }

    async fn query(
        &self,
        partition: &str,
        sort_prefix: &str,
        page: Option<&str>,
        limit: usize,
    ) -> siem_contracts::Result<KvPage> {
        self.inner.query(partition, sort_prefix, page, limit).await
    }

    async fn batch_get(&self, keys: &[KvKey]) -> siem_contracts::Result<Vec<Option<KvRecord>>> {
        self.before("batch_get").await;
        self.inner.batch_get(keys).await
    }
}

impl Storage {
    /// Before its first call of this kind, another one commits these batches, and then so many that the table forgets them.
    fn interrupted_event_committer(
        &self,
        call: &'static str,
        batches: Vec<Value>,
    ) -> EventCommitter {
        let other = self.new_event_committer();
        let others = async move {
            let more = (0..MANY).map(|number| batch(&format!("more-{number}"), "p", 1));
            for batch in batches.into_iter().chain(more) {
                let result = other.handle(&messages(&[batch])).await;
                assert_eq!(result.succeeded, ["0"]);
            }
        };
        let kv = Interrupted {
            inner: self.kv.clone(),
            call,
            others: Mutex::new(Some(Box::pin(others))),
        };
        let stores = Stores {
            tables: self.tables.clone(),
            kv: Arc::new(kv),
            turns: TableTurns::default(),
        };
        event_committer(stores, &self.queues, &built_programs())
    }

    fn commits(&self) -> usize {
        self.tables.inner().history(EVENTS).len()
    }
}

#[tokio::test]
async fn a_commit_that_leaves_the_list_during_a_look_is_still_seen() {
    let storage = Storage::new();
    storage.commit(&[batch("a", "q", 2)]).await;
    let committer = storage.interrupted_event_committer("batch_get", Vec::new());
    let repeated = messages(&[batch("a", "q", 2), batch("b", "p", 1)]);
    let first = committer.handle(&repeated).await;
    assert_eq!(
        (first.succeeded, first.retry),
        (vec!["0".into()], vec!["1".into()])
    );
    assert_eq!(storage.commits(), 1 + MANY);
}

/// It stands still between its look and its note, and the others go on.
#[tokio::test]
async fn a_late_note_does_not_replace_a_newer_one() {
    let storage = Storage::new();
    storage.commit(&[batch("a", "p", 1)]).await;
    for number in 0..4 {
        storage
            .commit(&[batch(&format!("b{number}"), "p", 1)])
            .await;
    }
    let late = storage.interrupted_event_committer("put_if_absent", vec![batch("a", "q", 2)]);
    let result = late.handle(&messages(&[batch("c", "p", 1)])).await;
    assert_eq!(result.retry, ["0"]);
    let commits = storage.commits();
    let repeated = storage.commit(&[batch("a", "q", 2)]).await;
    assert_eq!(repeated.succeeded, ["0"]);
    assert_eq!(storage.commits(), commits, "the rows are stored twice");
}
