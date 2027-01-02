//! What happens to one raw file in orders that random runs rarely meet. Nothing here is random: each step comes exactly where it hurts.

use std::pin::pin;
use std::sync::Arc;

use async_trait::async_trait;
use parsers::save_event_times;
use pipeline::{Seams, Stage};
use siem_contracts::decisions::RecordState;
use siem_contracts::interfaces::{BlobPage, BlobStore, Handler, Queue};
use siem_contracts::settings::default_event_times;
use siem_contracts::table_parts::PartNumber;
use siem_contracts::testing::{Chaos, Coverage, MemoryQueue, test_editor};
use siem_contracts::{BlobPath, Result, SourceScope, TableName, UnlikelyTime};
use table_rows::read_events;
use tokio::sync::Notify;

use crate::retention::{check_retention, status_of};
use crate::{DAY_MS, HOUR_MS, Log, Plan, Role, Run, World, send, source};

/// A log that arrives half an hour after its time, and one that is ten hours late. Only the second parser reads that one.
const LINES: [&str; 2] = [
    "<13>1 2026-01-15T10:00:00Z host app - - - in time",
    "<13>1 2026-01-15T00:30:00Z host app - - - late",
];

#[derive(Clone, Copy, PartialEq)]
enum StopsAfter {
    Reading,
    Writing,
}

/// Its user stops at a raw file until somebody lets it go on.
struct StoppingStore {
    inner: Arc<dyn BlobStore>,
    stops_after: StopsAfter,
    has_stopped: Notify,
    may_go_on: Notify,
}

impl StoppingStore {
    async fn stop_after(&self, step: StopsAfter, path: &BlobPath) {
        if step == self.stops_after && path.starts_with("raw/") {
            self.has_stopped.notify_one();
            self.may_go_on.notified().await;
        }
    }
}

#[async_trait]
impl BlobStore for StoppingStore {
    async fn put_new(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        self.inner.put_new(path, data).await?;
        self.stop_after(StopsAfter::Writing, path).await;
        Ok(())
    }

    async fn get(&self, path: &BlobPath) -> Result<Vec<u8>> {
        let found = self.inner.get(path).await?;
        self.stop_after(StopsAfter::Reading, path).await;
        Ok(found)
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

struct Story {
    world: World,
    /// The messages of both logs.
    envelopes: Vec<String>,
}

impl Story {
    /// Nothing has arrived yet.
    async fn new() -> Self {
        let plan = Plan { seed: 0, aim: None };
        let world = Run::new(&plan, Coverage::default()).await.world;
        let story = Self {
            envelopes: Vec::new(),
            world,
        };
        story.use_late_times(UnlikelyTime::Fail).await;
        story
    }

    /// Both logs are in one raw file, and nobody has read it yet.
    async fn with_both_logs() -> Self {
        let mut story = Self::new().await;
        for line in LINES {
            story.receive(line).await;
        }
        story.batch().await;
        story
    }

    async fn receive(&self, line: &str) {
        let log = Log {
            source_id: source("syslog"),
            number: 0,
            body: line.as_bytes().to_vec(),
        };
        let endpoint = self.seams(Role::Endpoint).endpoint();
        let record_id = send(&endpoint, &log).await.unwrap();
        self.world.journal.logs.acknowledged(&record_id);
    }

    /// Everything that has arrived is in one raw file afterwards.
    async fn batch(&mut self) {
        self.envelopes = self.world.queues.accepted.waiting_bodies();
        self.work(Stage::Batcher).await;
        assert_eq!(self.world.journal.raw_files.all().len(), 1);
    }

    fn seams(&self, role: Role) -> Seams {
        let calm = Arc::new(Chaos::new(0, 0, Coverage::default()));
        self.world.seams(role, &calm)
    }

    /// The next parser does this with the log that is late.
    async fn use_late_times(&self, otherwise: UnlikelyTime) {
        let mut times = default_event_times();
        times.scope = SourceScope::Source(source("syslog"));
        times.max_hours_late = 3.try_into().unwrap();
        times.otherwise = otherwise;
        let editor = test_editor(&*self.world.kv, &*self.world.clock);
        save_event_times(&editor, &times).await.unwrap();
        let promoter = self.seams(Role::Promoter).parser_promoter();
        assert_eq!(promoter.apply_settings().await.unwrap(), 1);
    }

    async fn read_again(&self) {
        let promoter = self.seams(Role::Promoter).parser_promoter();
        let count = promoter.replay(&source("syslog"), 1).await.unwrap();
        assert_eq!(count, 1);
    }

    fn input(&self, stage: Stage) -> &Arc<MemoryQueue> {
        stage.input(&self.world.queues)
    }

    /// Until nothing waits for the stage, whatever becomes of it.
    async fn work(&self, stage: Stage) {
        let handler = stage.start(&self.seams(Role::Stage(stage)));
        for _ in 0..100 {
            if self.input(stage).waiting() == 0 {
                return;
            }
            self.input(stage).deliver(&*handler, 10).await.unwrap();
        }
        panic!("{stage:?} is never finished");
    }

    async fn store_events(&self) {
        for part in PartNumber::all() {
            self.work(Stage::EventCommitter(part)).await;
        }
    }

    async fn parse_and_store(&self) {
        self.work(Stage::ParseWorker).await;
        self.store_events().await;
    }

    async fn sweep(&self) {
        let sweeper = self.seams(Role::Sweepers).raw_sweeper();
        assert_eq!(sweeper.sweep().await.unwrap().failed, 0);
    }

    /// The messages of the logs arrive once more.
    async fn repeat_messages(&self) {
        for envelope in &self.envelopes {
            self.world.queues.accepted.send(envelope).await.unwrap();
        }
    }

    fn batcher_that_stops(
        &self,
        stops_after: StopsAfter,
    ) -> (Arc<StoppingStore>, Box<dyn Handler>) {
        let mut seams = self.seams(Role::Stage(Stage::Batcher));
        let store = Arc::new(StoppingStore {
            inner: seams.blobs.clone(),
            stops_after,
            has_stopped: Notify::new(),
            may_go_on: Notify::new(),
        });
        seams.blobs = store.clone();
        (store, Stage::Batcher.start(&seams))
    }

    /// A batcher finds the raw file of a repeated message. Before it goes on, a better parser has read the file, and its time is over.
    /// Returns what Storage told about the first parser. Nobody has heard that yet.
    async fn delete_during_batching(&self) -> String {
        self.parse_and_store().await;
        let [late_result] = &self.world.queues.stored.waiting_bodies()[..] else {
            panic!("one parser has read one file");
        };
        self.repeat_messages().await;
        let (store, batcher) = self.batcher_that_stops(StopsAfter::Reading);
        let mut batching = pin!(self.input(Stage::Batcher).deliver(&*batcher, 10));
        tokio::select! {
            _ = &mut batching => panic!("it does not look at the file"),
            () = store.has_stopped.notified() => {}
        }
        self.use_late_times(UnlikelyTime::UseArrival).await;
        self.read_again().await;
        self.parse_and_store().await;
        self.work(Stage::RecordMarker).await;
        self.world.clock.advance_ms(2 * DAY_MS);
        self.sweep().await;
        assert!(self.world.journal.raw_files.all()[0].is_deleted);
        store.may_go_on.notify_one();
        batching.await.unwrap();
        late_result.clone()
    }

    /// A batcher stops right after it has written the file. Its messages come back one by one, so they get other files.
    async fn bring_the_file_back(&self) {
        self.repeat_messages().await;
        let (store, batcher) = self.batcher_that_stops(StopsAfter::Writing);
        tokio::select! {
            _ = self.input(Stage::Batcher).deliver(&*batcher, 10) => panic!("it does not write the file"),
            () = store.has_stopped.notified() => {}
        }
        let handler = Stage::Batcher.start(&self.seams(Role::Stage(Stage::Batcher)));
        for _ in &self.envelopes {
            self.input(Stage::Batcher)
                .deliver(&*handler, 1)
                .await
                .unwrap();
        }
    }

    /// Everything comes to an end, and then the files and the notes about them must be right.
    async fn finish(&self) {
        self.parse_and_store().await;
        self.work(Stage::RecordMarker).await;
        self.sweep().await;
        let events = self.world.visible(TableName::Events, read_events).await;
        check_retention(&self.world, &events).await;
    }
}

#[tokio::test]
async fn a_file_that_is_deleted_during_batching_gets_no_new_status() {
    let story = Story::with_both_logs().await;
    story.delete_during_batching().await;
    story.finish().await;
    assert_eq!(story.world.queues.announced.dead_letters(), []);
}

#[tokio::test]
async fn a_late_result_does_not_make_a_deleted_log_wait_again() {
    let story = Story::with_both_logs().await;
    let late_result = story.delete_during_batching().await;
    story.parse_and_store().await;
    story.bring_the_file_back().await;
    story.world.queues.stored.send(&late_result).await.unwrap();
    story.finish().await;
}

/// The sender did not hear that its log had arrived. Only the first copy comes before the limit.
#[tokio::test]
async fn a_repeated_log_can_be_too_late_although_the_first_was_not() {
    let mut story = Story::new().await;
    story.receive(LINES[0]).await;
    story.world.clock.advance_ms(3 * HOUR_MS);
    story.receive(LINES[0]).await;
    story.batch().await;
    story.finish().await;
    let file = &story.world.journal.raw_files.all()[0];
    let status = status_of(&story.world, file).await.unwrap();
    let expected = [RecordState::Parsed, RecordState::Pending];
    assert_eq!(status.record_states.states(), expected);
}
