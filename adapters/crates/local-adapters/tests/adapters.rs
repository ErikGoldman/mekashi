use std::sync::Arc;

use async_trait::async_trait;
use local_adapters::{
    LocalBlobStore, LocalDatabase, LocalKv, LocalQueue, LocalSecrets, MessageState, QueueSettings,
};
use siem_contracts::interfaces::{
    BlobStore, Disposition, GroupCounts, Handler, Kv, KvKey, Message, Queue, RunningCounts,
};
use siem_contracts::testing::suite::{
    ADAPTER_SCENARIOS, AdapterControls, AdapterTarget, run_scenarios,
};
use siem_contracts::testing::{DuplicatingQueue, FaultTiming, Faulty, ManualClock};
use siem_contracts::{BlobPath, ErrorKind, Result, Timestamp};
use tempfile::TempDir;

const NO_RETRY_DELAY: QueueSettings = QueueSettings {
    lease_ms: 60_000,
    first_retry_delay_ms: 0,
    max_retry_delay_ms: 0,
};

struct Local {
    folder: TempDir,
    clock: Arc<ManualClock>,
    database: LocalDatabase,
}

impl Local {
    fn new() -> Self {
        let start = Timestamp::try_from("2026-01-01T00:00:00.000Z").unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        let folder = TempDir::new().unwrap();
        let database = LocalDatabase::open(&folder.path().join("db"), clock.clone()).unwrap();
        Self {
            folder,
            clock,
            database,
        }
    }

    fn queue(&self, name: &str, settings: QueueSettings) -> LocalQueue {
        LocalQueue {
            database: self.database.clone(),
            name: name.to_owned(),
            settings,
        }
    }

    fn blobs(&self) -> LocalBlobStore {
        LocalBlobStore::open(&self.folder.path().join("blobs")).unwrap()
    }
}

#[tokio::test]
async fn local_adapters_pass_the_adapter_scenarios() {
    run_scenarios(ADAPTER_SCENARIOS, local_target).await;
}

#[tokio::test]
async fn counts_that_nobody_needs_are_deleted() {
    let local = Local::new();
    let kv = LocalKv {
        database: local.database.clone(),
    };
    let add_one = async |sort: &str, keep_until: &str| {
        let group = KvKey {
            partition: "p".into(),
            sort: sort.into(),
        };
        let one = GroupCounts {
            counting: 1,
            ..GroupCounts::default()
        };
        let keep_until = keep_until.parse().unwrap();
        kv.add(&group, one, &keep_until).await.unwrap().counting
    };
    assert_eq!(add_one("a", "2026-01-02T00:00:00.000Z").await, 1);
    assert_eq!(add_one("b", "2026-01-02T00:00:00.000Z").await, 1);
    // A later change keeps it longer.
    assert_eq!(add_one("b", "2026-01-04T00:00:00.000Z").await, 2);
    local.clock.advance_ms(2 * 24 * 60 * 60 * 1000);
    assert_eq!(add_one("b", "2026-01-05T00:00:00.000Z").await, 3);
    let database = rusqlite::Connection::open(local.folder.path().join("db")).unwrap();
    let left = database.query_row("SELECT count(*) FROM group_counts", [], |row| {
        row.get::<_, u32>(0)
    });
    assert_eq!(left.unwrap(), 1);
}

fn local_target() -> AdapterTarget {
    let local = Local::new();
    let database = &local.database;
    let queue = Arc::new(DuplicatingQueue::new(local.queue("q", NO_RETRY_DELAY)));
    let secrets = Arc::new(LocalSecrets {
        database: database.clone(),
    });
    let kv = Arc::new(LocalKv {
        database: database.clone(),
    });
    let controls = Arc::new(LocalControls {
        blobs: Arc::new(Faulty::new(Arc::new(local.blobs()))),
        faulty_queue: Arc::new(Faulty::new(queue.clone())),
        kv: Arc::new(Faulty::new(kv)),
        faulty_secrets: Arc::new(Faulty::new(secrets.clone())),
        queue,
        secrets,
        local,
    });
    AdapterTarget {
        blobs: controls.blobs.clone(),
        queue: controls.faulty_queue.clone(),
        kv: controls.kv.clone(),
        counts: controls.kv.clone(),
        secrets: controls.faulty_secrets.clone(),
        clock: controls.local.clock.clone(),
        controls,
    }
}

struct LocalControls {
    local: Local,
    blobs: Arc<Faulty<LocalBlobStore>>,
    queue: Arc<DuplicatingQueue<LocalQueue>>,
    faulty_queue: Arc<Faulty<DuplicatingQueue<LocalQueue>>>,
    kv: Arc<Faulty<LocalKv>>,
    secrets: Arc<LocalSecrets>,
    faulty_secrets: Arc<Faulty<LocalSecrets>>,
}

#[async_trait]
impl AdapterControls for LocalControls {
    fn advance_clock(&self, milliseconds: i64) {
        self.local.clock.advance_ms(milliseconds);
    }

    async fn put_secret(&self, name: &str, value: &str) {
        self.secrets.put(name, value).await.unwrap();
    }

    fn fail_next(&self, operation: &str, kind: ErrorKind, timing: FaultTiming) {
        let faults = match operation.split_once('.').unwrap().0 {
            "blob" => &self.blobs.faults,
            "queue" => &self.faulty_queue.faults,
            "kv" | "counts" => &self.kv.faults,
            "secrets" => &self.faulty_secrets.faults,
            _ => panic!("cannot inject a fault into {operation}"),
        };
        faults.fail_next(operation, kind, timing);
    }

    fn duplicate_next_message(&self) {
        self.queue.duplicate_next();
    }

    fn reverse_next_batch(&self) {
        self.queue.reverse_next();
    }

    async fn deliver_batch(&self, handler: &dyn Handler, max_batch: usize) -> Result<()> {
        let order = self.queue.next_order(handler, max_batch);
        self.queue.queue.deliver(&order, order.max_batch).await?;
        Ok(())
    }

    async fn dead_letter_bodies(&self) -> Vec<String> {
        let messages = self.queue.queue.recent(100).await.unwrap();
        messages
            .into_iter()
            .filter(|message| message.state == MessageState::DeadLetter)
            .map(|message| message.body)
            .collect()
    }
}

/// Records the attempts it sees and asks for a retry of everything.
#[derive(Default)]
struct AlwaysRetry(std::sync::Mutex<Vec<u32>>);

#[async_trait]
impl Handler for AlwaysRetry {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        self.0
            .lock()
            .unwrap()
            .extend(messages.iter().map(|m| m.attempt));
        Disposition {
            retry: messages.iter().map(|m| m.message_id.clone()).collect(),
            ..Disposition::default()
        }
    }
}

/// Never finishes, like a process that was killed.
struct Hangs;

#[async_trait]
impl Handler for Hangs {
    async fn handle(&self, _: &[Message]) -> Disposition {
        std::future::pending().await
    }
}

#[tokio::test]
async fn a_message_comes_back_when_its_handler_dies() {
    let local = Local::new();
    let queue = local.queue("q", QueueSettings::default());
    queue.send("a").await.unwrap();
    let dead = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        queue.deliver(&Hangs, 1),
    );
    assert!(dead.await.is_err());
    let handler = AlwaysRetry::default();

    local
        .clock
        .advance_ms(QueueSettings::default().lease_ms - 1);
    assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 0);
    local.clock.advance_ms(1);
    assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 1);
    assert_eq!(*handler.0.lock().unwrap(), [2]);
}

#[tokio::test]
async fn released_messages_come_back_at_once() {
    let local = Local::new();
    let queue = local.queue("q", QueueSettings::default());
    queue.send("a").await.unwrap();
    let dead = tokio::time::timeout(
        std::time::Duration::from_millis(200),
        queue.deliver(&Hangs, 1),
    );
    assert!(dead.await.is_err());
    assert_eq!(queue.counts().await.unwrap().in_progress, 1);

    queue.release_leases().await.unwrap();
    assert_eq!(queue.deliver(&AlwaysRetry::default(), 1).await.unwrap(), 1);
}

#[tokio::test]
async fn retries_wait_longer_each_time() {
    let local = Local::new();
    let settings = QueueSettings {
        max_retry_delay_ms: 3_000,
        ..QueueSettings::default()
    };
    let queue = local.queue("q", settings);
    let handler = AlwaysRetry::default();
    queue.send("a").await.unwrap();
    assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 1);
    for delay in [1_000, 2_000, 3_000, 3_000] {
        local.clock.advance_ms(delay - 1);
        assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 0, "{delay}");
        local.clock.advance_ms(1);
        assert_eq!(queue.deliver(&handler, 1).await.unwrap(), 1, "{delay}");
    }
}

#[tokio::test]
async fn queues_do_not_share_messages() {
    let local = Local::new();
    let (one, two) = (
        local.queue("1", NO_RETRY_DELAY),
        local.queue("2", NO_RETRY_DELAY),
    );
    one.send("a").await.unwrap();
    assert_eq!(two.deliver(&AlwaysRetry::default(), 1).await.unwrap(), 0);
    assert_eq!(two.recent(10).await.unwrap().len(), 0);
    assert_eq!(one.counts().await.unwrap().waiting, 1);
}

#[tokio::test]
async fn data_is_there_after_opening_the_files_again() {
    let local = Local::new();
    let path: BlobPath = "raw/a/1".parse().unwrap();
    let key = KvKey {
        partition: "p".into(),
        sort: "s".into(),
    };
    local.blobs().put_new(&path, b"x").await.unwrap();
    let kv = LocalKv {
        database: local.database.clone(),
    };
    kv.put_if_absent(&key, "1", None).await.unwrap();
    local.queue("q", NO_RETRY_DELAY).send("a").await.unwrap();

    let file = local.folder.path().join("db");
    let database = LocalDatabase::open(&file, local.clock.clone()).unwrap();
    let queue = LocalQueue {
        database: database.clone(),
        name: "q".into(),
        settings: NO_RETRY_DELAY,
    };
    assert_eq!(local.blobs().get(&path).await.unwrap(), b"x");
    assert_eq!(LocalKv { database }.get(&key).await.unwrap().value, "1");
    assert_eq!(queue.counts().await.unwrap().waiting, 1);
}

#[tokio::test]
async fn a_blob_cannot_be_outside_the_root() {
    let local = Local::new();
    for path in ["raw/../../escaped", "raw/./a"] {
        let path: BlobPath = path.parse().unwrap();
        let error = local.blobs().put_new(&path, b"x").await.unwrap_err();
        assert_eq!(error.kind, ErrorKind::Permanent);
    }
}
