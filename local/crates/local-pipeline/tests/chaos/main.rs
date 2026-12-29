//! Runs all stages at once and disturbs every call between two processes: errors, crashes, delays,
//! repeated messages and messages in another order. Afterwards nothing may be lost or doubled.
//!
//! It uses the wiring of the real pipeline, and fails if a call between processes was not disturbed
//! in every way. So a new stage or queue is covered without a change here.
//!
//! `CHAOS_SEED=7 cargo test -p local-pipeline --test chaos` repeats one run. `make chaos` makes many
//! more of them, and starts at `CHAOS_FIRST_SEED`. A seed repeats almost everything: the parser runs on
//! a thread of its own and the batcher is a real process, so their timing can differ.

mod journal;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use async_trait::async_trait;
use decision_programs::built_programs;
use futures::future::join_all;
use ingest::{Endpoint, InboxSweeper, KEEP_INBOX_DAYS, RawSweeper, Submission};
use local_pipeline::{LocalStage, Programs, Queues, Seams, install_local_settings};
use parsers::{read_events, read_failures};
use siem_contracts::decisions::{
    BatchDisposition, Batching, CommitPlanner, Decision, DecisionProgram, InboxCleanup, Parsing,
    RawRetention, StageLogic, StageProgram,
};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::raw_object::decompress;
use siem_contracts::testing::{
    Chaos, Coverage, Faults, Faulty, ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue, unpack,
};
use siem_contracts::{
    ActiveParser, BatchCommitted, BlobPath, Event, RawObjectRef, RawObjectStatus, SourceId,
    SourceScope, TableName, Timestamp, kv_keys,
};
use storage::Tables;
use storage::testing::MemoryTables;

use journal::{Journal, Note, Recorded, RecordedHandler, RecordedQueue};

const RUNS: u64 = 100;
const STEPS: u32 = 120;
const TROUBLE_IN: u32 = 20;
const HOUR_MS: i64 = 60 * 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;
const LARGE_BODY_BYTES: usize = 200_000;
const SOURCES: [&str; 2] = ["syslog", "cloudtrail"];

/// What outlives every process.
struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    blobs: Arc<MemoryBlobStore>,
    tables: Arc<MemoryTables>,
    queues: Queues<Arc<MemoryQueue>>,
    journal: Arc<Journal>,
}

#[derive(Clone, Copy, Debug)]
enum Role {
    Endpoint,
    Stage(LocalStage),
    Sweepers,
}

enum Program {
    Endpoint(Endpoint),
    Stage(LocalStage, Box<dyn Handler>),
    Sweepers(RawSweeper, InboxSweeper),
}

struct Process {
    role: Role,
    program: Program,
    chaos: Arc<Chaos>,
}

/// What a sender keeps until the endpoint acknowledges it.
#[derive(Clone)]
struct Log {
    source_id: SourceId,
    number: u64,
    body: Vec<u8>,
}

struct Run {
    world: World,
    random: fastrand::Rng,
    coverage: Coverage,
    trouble_in: u32,
    unsent: Vec<Log>,
    /// By record ID.
    acknowledged: HashMap<String, Log>,
    next_number: u64,
}

impl World {
    fn new() -> Self {
        let start = Timestamp::try_from("2026-01-15T10:00:00.000Z").unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            blobs: Arc::default(),
            tables: Arc::default(),
            queues: Queues::new(|_| Arc::default()),
            journal: Arc::default(),
            clock,
        }
    }

    fn start(&self, role: Role, chaos: Arc<Chaos>) -> Process {
        let seams = Seams {
            kv: disturbed(&self.recorded(&self.kv), &chaos, role, "kv"),
            blobs: disturbed(&self.recorded(&self.blobs), &chaos, role, "blobs"),
            clock: self.clock.clone(),
            tables: disturbed(&self.recorded(&self.tables), &chaos, role, "tables"),
            queues: self
                .recorded_queues()
                .map(|name, queue| disturbed(queue, &chaos, role, name) as Arc<dyn Queue>),
            programs: disturbed_programs(&chaos, role),
        };
        let program = match role {
            Role::Endpoint => Program::Endpoint(seams.endpoint()),
            Role::Stage(stage) => Program::Stage(stage, stage.start(&seams)),
            Role::Sweepers => Program::Sweepers(seams.raw_sweeper(), seams.inbox_sweeper()),
        };
        Process {
            role,
            program,
            chaos,
        }
    }

    fn recorded<T>(&self, inner: &Arc<T>) -> Arc<Recorded<T>> {
        Arc::new(Recorded {
            inner: inner.clone(),
            journal: self.journal.clone(),
        })
    }

    fn recorded_queues(&self) -> Queues<Arc<RecordedQueue<MemoryQueue>>> {
        let recorded = |queue: &Arc<MemoryQueue>, sent: Note| {
            Arc::new(RecordedQueue {
                inner: queue.clone(),
                journal: self.journal.clone(),
                sent,
            })
        };
        Queues {
            accepted: recorded(&self.queues.accepted, |j, body| j.logs.sent(body)),
            announced: recorded(&self.queues.announced, |j, body| {
                j.logs.file_announced(body)
            }),
            parsed: recorded(&self.queues.parsed, |j, body| j.commits.asked_for(body)),
            committed: recorded(&self.queues.committed, |j, body| j.commits.announced(body)),
            ..self.queues.map(|_, queue| recorded(queue, |_, _| {}))
        }
    }

    async fn raw_objects(&self) -> Vec<RawObjectRef> {
        let mut found = Vec::new();
        for source_id in SOURCES.map(source) {
            let partition = kv_keys::raw_object_statuses(&source_id);
            let page = self.kv.query(&partition, "", None, usize::MAX).await;
            found.extend(page.unwrap().records.iter().map(|record| {
                let status: RawObjectStatus = serde_json::from_str(&record.value).unwrap();
                status.raw_object
            }));
        }
        found
    }

    async fn record_ids(&self, raw_object: &RawObjectRef) -> Vec<String> {
        record_ids_in(&self.blobs.get(&raw_object.path).await.unwrap())
    }

    async fn visible<T, E: std::fmt::Debug>(
        &self,
        table: TableName,
        read: fn(Vec<u8>) -> Result<Vec<T>, E>,
    ) -> Vec<T> {
        let mut rows = Vec::new();
        for file in self.tables.files(table) {
            let found = read(self.blobs.get(&file.path).await.unwrap()).unwrap();
            assert_eq!(found.len() as u64, file.row_count, "{}", file.path.as_str());
            rows.extend(found);
        }
        rows
    }
}

fn record_ids_in(raw_file: &[u8]) -> Vec<String> {
    let framed = decompress(raw_file, &sha256(raw_file)).unwrap();
    let records = unpack(&framed).expect("a raw file is never damaged");
    records
        .iter()
        .map(|record| record.envelope_header().unwrap().record_id.to_string())
        .collect()
}

fn disturbed<T>(inner: &Arc<T>, chaos: &Arc<Chaos>, role: Role, name: &str) -> Arc<Faulty<T>> {
    let faults = Faults::random(chaos.clone(), &format!("{role:?} to {name}"));
    Arc::new(Faulty::with_faults(inner.clone(), faults))
}

fn disturbed_programs(chaos: &Arc<Chaos>, role: Role) -> Programs {
    fn disturb<D: Decision>(
        program: Arc<dyn DecisionProgram<D>>,
        chaos: &Arc<Chaos>,
        role: Role,
    ) -> Arc<dyn DecisionProgram<D>> {
        disturbed(&Arc::new(program), chaos, role, "program")
    }
    fn disturb_stage<S: StageLogic>(
        program: Arc<dyn StageProgram<S>>,
        chaos: &Arc<Chaos>,
        role: Role,
    ) -> Arc<dyn StageProgram<S>> {
        disturbed(&Arc::new(program), chaos, role, "program")
    }
    let real = Programs::with_stand_ins(&built_programs());
    Programs {
        batcher: disturb_stage(real.batcher, chaos, role),
        parse_worker: disturb_stage(real.parse_worker, chaos, role),
        retention: disturb(real.retention, chaos, role),
        cleanup: disturb(real.cleanup, chaos, role),
        planner: disturb(real.planner, chaos, role),
        disposition: disturb(real.disposition, chaos, role),
    }
}

/// Also disturbs the last step of a delivery, in which the queue hears what became of the batch.
struct Delivery<'a> {
    handler: &'a dyn Handler,
    chaos: &'a Chaos,
    stage: LocalStage,
}

#[async_trait]
impl Handler for Delivery<'_> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let work = async { Ok(self.handler.handle(messages).await) };
        let seam = format!("{:?} to its queue: finish", self.stage);
        // The queue retries a batch without a disposition.
        self.chaos.around(&seam, work).await.unwrap_or_default()
    }
}

impl Process {
    /// Returns what the endpoint acknowledged, and whether the process is still there.
    async fn work(
        &self,
        world: &World,
        max_batch: usize,
        log: Option<Log>,
    ) -> (Option<Sent>, bool) {
        tokio::select! {
            biased;
            () = self.chaos.crashed() => (None, false),
            sent = self.work_undisturbed(world, max_batch, log) => (sent, true),
        }
    }

    async fn work_undisturbed(
        &self,
        world: &World,
        max_batch: usize,
        log: Option<Log>,
    ) -> Option<Sent> {
        match &self.program {
            Program::Endpoint(endpoint) => {
                let log = log?;
                let record_id = send(endpoint, &log).await?;
                world.journal.logs.acknowledged(&record_id);
                return Some(Sent { record_id, log });
            }
            Program::Stage(stage, handler) => {
                let delivery = Delivery {
                    handler: &**handler,
                    chaos: &self.chaos,
                    stage: *stage,
                };
                let finished: Note = match stage {
                    LocalStage::Batcher => |j, body| j.logs.finished(body),
                    LocalStage::EventCommitter => |j, body| j.commits.finished(body),
                    _ => |_, _| {},
                };
                let recorded = RecordedHandler {
                    inner: &delivery,
                    journal: &world.journal,
                    finished,
                };
                // It fails if there was no disposition, and the batch is then waiting again.
                let _ = stage
                    .input(&world.queues)
                    .deliver(&recorded, max_batch)
                    .await;
            }
            Program::Sweepers(raw, inbox) => {
                let _ = raw.sweep().await;
                let _ = inbox.sweep().await;
            }
        }
        None
    }
}

struct Sent {
    record_id: String,
    log: Log,
}

async fn send(endpoint: &Endpoint, log: &Log) -> Option<String> {
    let source_id = endpoint
        .authenticate(&log.source_id, local_pipeline::LOCAL_CREDENTIAL)
        .await
        .ok()?;
    let submission = Submission {
        content_type: "text/plain".parse().unwrap(),
        idempotency_key: Some(log.number.to_string()),
        body: log.body.clone(),
    };
    let record_id = endpoint.accept(source_id, submission).await.ok()?;
    Some(record_id.to_string())
}

/// Without a time to live, the sweeper would have nothing to decide.
async fn keep_raw_files_for_a_day(kv: &dyn Kv) {
    let setting =
        r#"{"schema_version":1,"scope":{"kind":"global"},"raw_ttl":{"kind":"days","days":1}}"#;
    let key = kv_keys::raw_ttl(&SourceScope::Global);
    kv.put_if_absent(&key, setting, None).await.unwrap();
}

fn source(name: &str) -> SourceId {
    SourceId::try_from(name).unwrap()
}

impl Run {
    async fn new(seed: u64, coverage: Coverage) -> Self {
        let world = World::new();
        install_local_settings(&*world.kv).await.unwrap();
        keep_raw_files_for_a_day(&*world.kv).await;
        Self {
            world,
            random: fastrand::Rng::with_seed(seed),
            coverage,
            trouble_in: TROUBLE_IN,
            unsent: Vec::new(),
            acknowledged: HashMap::new(),
            next_number: 0,
        }
    }

    fn start(&mut self, role: Role) -> Process {
        let seed = self.random.u64(..);
        let chaos = Chaos::new(seed, self.trouble_in, self.coverage.clone());
        self.world.start(role, Arc::new(chaos))
    }

    /// Two of each stage, because a deployment can run more than one.
    fn start_all(&mut self) -> Vec<Process> {
        let stages = LocalStage::ALL.map(Role::Stage);
        let mut roles = [stages, stages].concat();
        roles.extend([Role::Endpoint, Role::Endpoint, Role::Sweepers]);
        roles.into_iter().map(|role| self.start(role)).collect()
    }

    async fn disturb(&mut self) {
        let mut processes = self.start_all();
        for _ in 0..STEPS {
            self.world.clock.advance_ms(self.random.i64(0..HOUR_MS));
            self.write_logs();
            if self.random.u32(0..15) == 0 {
                self.promote_a_parser_and_replay().await;
            }
            for queue in self.world.queues.all() {
                queue.shuffle(&mut self.random);
                if self.random.u32(0..10) == 0 {
                    queue.duplicate_one(&mut self.random);
                }
            }
            self.random.shuffle(&mut processes);
            self.work_together(&mut processes[..4]).await;
        }
    }

    /// Without further trouble everything must come to an end.
    async fn recover(&mut self) {
        self.trouble_in = 0;
        self.world.clock.advance_ms(DAY_MS);
        let mut processes = self.start_all();
        for _ in 0..1_000 {
            if self.unsent.is_empty() && self.unfinished() == 0 {
                return;
            }
            for process in processes.chunks_mut(1) {
                self.work_together(process).await;
            }
        }
        panic!("{} messages are never finished", self.unfinished());
    }

    /// Much later the temporary copies of large requests may go. No queue keeps a message that long.
    async fn clean_up(&mut self) {
        self.trouble_in = TROUBLE_IN;
        self.world
            .clock
            .advance_ms(2 * i64::from(KEEP_INBOX_DAYS) * DAY_MS);
        let mut sweepers = [self.start(Role::Sweepers), self.start(Role::Sweepers)];
        for _ in 0..5 {
            self.work_together(&mut sweepers).await;
        }
    }

    /// Detections, which would read the last queue, does not exist yet.
    fn unfinished(&self) -> usize {
        let inputs = LocalStage::ALL.map(|stage| stage.input(&self.world.queues).waiting());
        inputs.into_iter().sum()
    }

    /// All calls of the given processes are mixed with each other.
    async fn work_together(&mut self, processes: &mut [Process]) {
        let work: Vec<_> = processes
            .iter()
            .map(|process| {
                let is_endpoint = matches!(process.role, Role::Endpoint);
                let log = is_endpoint.then(|| self.random.choice(&self.unsent).cloned());
                process.work(&self.world, self.random.usize(1..8), log.flatten())
            })
            .collect();
        let results = join_all(work).await;
        for (process, (sent, is_alive)) in processes.iter_mut().zip(results) {
            if let Some(Sent { record_id, log }) = sent {
                self.unsent.retain(|unsent| unsent.number != log.number);
                self.acknowledged.insert(record_id, log);
            }
            if !is_alive {
                *process = self.start(process.role);
            }
        }
    }

    /// All of them are syslog, so those of another source cannot be parsed.
    fn write_logs(&mut self) {
        for _ in 0..self.random.usize(0..3) {
            self.next_number += 1;
            let number = self.next_number;
            let line = format!("<13>1 2026-01-15T10:00:00Z host app - - - log {number} ");
            let mut body = line.into_bytes();
            if self.random.u32(0..8) == 0 {
                body.resize(LARGE_BODY_BYTES, b'x');
            }
            self.unsent.push(Log {
                source_id: source(self.random.choice(SOURCES).unwrap()),
                number,
                body,
            });
        }
    }

    /// The new parser has the same program under another name.
    async fn promote_a_parser_and_replay(&mut self) {
        let kv = &self.world.kv;
        let source_id = source(self.random.choice(SOURCES).unwrap());
        let record = kv.get(&kv_keys::active_parser(&source_id)).await.unwrap();
        let mut parser: ActiveParser = serde_json::from_str(&record.value).unwrap();
        parser.promotion_seq = parser.promotion_seq.checked_add(1).unwrap();
        parser.parser_id = format!("parser-{}", parser.promotion_seq).parse().unwrap();
        let value = serde_json::to_string(&parser).unwrap();
        kv.compare_and_set(&record.key, &record.version, &value, None)
            .await
            .unwrap();
        for raw_object in self.world.raw_objects().await {
            if raw_object.source_id == source_id && self.random.bool() {
                let message = serde_json::to_string(&raw_object).unwrap();
                self.world.queues.announced.send(&message).await.unwrap();
            }
        }
    }

    async fn check(&self) {
        for queue in self.world.queues.all() {
            assert_eq!(queue.dead_letters(), [], "a message was given up");
        }
        let events = self.world.visible(TableName::Events, read_events).await;
        self.check_every_log_arrived(&events).await;
        self.check_rows_match_raw_objects(&events).await;
        self.check_versions(&events).await;
        self.check_stats().await;
        self.check_announcements().await;
        self.check_raw_files_are_kept().await;
        self.world.journal.check().await;
    }

    async fn check_every_log_arrived(&self, events: &[Event]) {
        let texts: HashMap<&str, &str> = events
            .iter()
            .map(|event| {
                (
                    event.record_id.as_str(),
                    event.ocsf.extra["message"].as_str().unwrap(),
                )
            })
            .collect();
        let failures = self
            .world
            .visible(TableName::ParseFailures, read_failures)
            .await;
        let failed: HashSet<&str> = failures.iter().map(|f| f.record_id.as_str()).collect();
        assert!(!self.acknowledged.is_empty());
        for (record_id, log) in &self.acknowledged {
            let number = log.number;
            if *log.source_id == *"syslog" {
                let text = texts.get(record_id.as_str());
                let text = text.unwrap_or_else(|| panic!("log {number} was lost"));
                assert!(
                    text.starts_with(&format!("log {number}")),
                    "log {number}: {text}"
                );
            } else {
                assert!(failed.contains(record_id.as_str()), "log {number} was lost");
            }
        }
    }

    /// A sender that repeats a request can put a record into one raw object twice, or into two of
    /// them. Queries hide the copies. Storage must not add any of its own, and must not drop any.
    async fn check_rows_match_raw_objects(&self, events: &[Event]) {
        let mut stored: HashMap<&str, Vec<&str>> = HashMap::new();
        for event in events {
            let records = stored.entry(&event.raw_object_id).or_default();
            records.push(&event.record_id);
        }
        for raw_object in self.world.raw_objects().await {
            let Some(mut stored) = stored.remove(raw_object.raw_object_id.as_str()) else {
                continue;
            };
            let mut records = self.world.record_ids(&raw_object).await;
            stored.sort_unstable();
            records.sort_unstable();
            assert_eq!(stored, records, "{:?}", raw_object.raw_object_id);
        }
        assert!(stored.is_empty(), "rows of an unknown raw object");
    }

    /// Everything that a parser staged was announced in the end, or parsed again by a newer one.
    async fn check_versions(&self, events: &[Event]) {
        let mut staged = BTreeMap::new();
        let page = self.world.blobs.list("staged/events/", None, usize::MAX);
        for path in page.await.unwrap().paths {
            for event in read_events(self.world.blobs.get(&path).await.unwrap()).unwrap() {
                let newest = staged.entry(event.raw_object_id).or_insert(0);
                *newest = event.promotion_seq.max(*newest);
            }
        }
        let visible: BTreeSet<_> = events
            .iter()
            .map(|event| (event.raw_object_id.clone(), event.promotion_seq))
            .collect();
        assert_eq!(
            visible,
            staged.into_iter().collect(),
            "not the newest parser"
        );
    }

    /// A stage can stop between its result and its count. The retry then counts the log, but maybe in
    /// another raw object or for a newer parser.
    async fn check_stats(&self) {
        let rows = self.world.tables.rows(TableName::StageStats);
        let mut keys = HashSet::new();
        for row in &rows {
            let key = ["stage", "source_id", "stat_id"].map(|field| row[field].as_str().unwrap());
            assert!(keys.insert(key), "{key:?} is counted twice");
        }
        let counted: HashSet<(&str, &str)> = keys
            .into_iter()
            .map(|[stage, _, stat_id]| (stage, stat_id.split('-').next().unwrap()))
            .collect();
        let mut counted_logs = HashSet::new();
        for raw_object in self.world.raw_objects().await {
            for record_id in self.world.record_ids(&raw_object).await {
                for stage in ["ingest", "parse"] {
                    if counted.contains(&(stage, &raw_object.raw_object_id)) {
                        counted_logs.insert((stage, record_id.clone()));
                    }
                }
            }
        }
        for (record_id, log) in &self.acknowledged {
            for stage in ["ingest", "parse"] {
                let is_counted = counted_logs.contains(&(stage, record_id.clone()));
                assert!(is_counted, "{stage} did not count log {}", log.number);
            }
        }
    }

    /// Later stages heard of the snapshot that holds the rows of each raw object.
    async fn check_announcements(&self) {
        let heard = Heard::default();
        let committed = &self.world.queues.committed;
        while committed.waiting() > 0 {
            committed.deliver(&heard, 100).await.unwrap();
        }
        let heard = heard.0.into_inner().unwrap();
        let past = self.world.tables.commits_after(TableName::Events, None);
        let mut newest = BTreeMap::new();
        for commit in past.await.unwrap().commits {
            for item in commit.items {
                let raw_object_id = item["raw_object_id"].as_str().unwrap().to_owned();
                newest.insert(raw_object_id, commit.snapshot_id.to_string());
            }
        }
        for expected in newest {
            assert!(heard.contains(&expected), "{expected:?} was not announced");
        }
    }

    async fn check_raw_files_are_kept(&self) {
        for raw_object in self.world.raw_objects().await {
            let path: &BlobPath = &raw_object.path;
            assert!(self.world.blobs.get(path).await.is_ok(), "{path:?} is gone");
        }
    }
}

#[derive(Default)]
struct Heard(std::sync::Mutex<HashSet<(String, String)>>);

#[async_trait]
impl Handler for Heard {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut heard = self.0.lock().unwrap();
        for message in messages {
            let committed: BatchCommitted = serde_json::from_str(&message.body).unwrap();
            let snapshot = committed.snapshot_id.to_string();
            heard.insert((committed.raw_object_id.to_string(), snapshot));
        }
        Disposition {
            succeeded: messages.iter().map(|m| m.message_id.clone()).collect(),
            ..Disposition::default()
        }
    }
}

fn run(seed: u64, coverage: &Coverage) {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut run = Run::new(seed, coverage.clone()).await;
        run.disturb().await;
        run.recover().await;
        run.clean_up().await;
        run.check().await;
    });
}

/// A call that no run makes would otherwise go unnoticed.
fn assert_each_is_used(seams: &[String]) {
    let queues = Queues::new(|name| format!("to {name}: queue.send"));
    let queues = queues.all().map(String::clone);
    let programs = [
        RawRetention::PROGRAM,
        InboxCleanup::PROGRAM,
        Batching::PROGRAM,
        Parsing::PROGRAM,
        CommitPlanner::PROGRAM,
        BatchDisposition::PROGRAM,
    ];
    let programs = programs.map(|name| format!("to program: {name}"));
    let deletion = ["to blobs: blob.delete".to_owned()];
    for expected in queues.iter().chain(&programs).chain(&deletion) {
        let is_used = seams.iter().any(|seam| seam.ends_with(expected));
        assert!(is_used, "no run has a call {expected}");
    }
}

fn number_from(variable: &str) -> Option<u64> {
    let text = env::var(variable).ok()?;
    Some(text.parse().expect("a number"))
}

#[test]
fn nothing_is_lost_or_doubled_whatever_goes_wrong_between_processes() {
    let coverage = Coverage::default();
    if let Some(seed) = number_from("CHAOS_SEED") {
        return run(seed, &coverage);
    }
    let runs = number_from("CHAOS_RUNS").unwrap_or(RUNS);
    let first_seed = number_from("CHAOS_FIRST_SEED").unwrap_or(0);
    let next_seed = AtomicU64::new(first_seed);
    let failed = std::sync::Mutex::new(Vec::new());
    let threads = thread::available_parallelism().map_or(4, |count| count.get().min(8));
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                loop {
                    let seed = next_seed.fetch_add(1, Ordering::Relaxed);
                    if seed >= first_seed + runs {
                        return;
                    }
                    if catch_unwind(AssertUnwindSafe(|| run(seed, &coverage))).is_err() {
                        failed.lock().unwrap().push(seed);
                    }
                }
            });
        }
    });
    let failed = failed.into_inner().unwrap();
    assert!(failed.is_empty(), "repeat one with CHAOS_SEED: {failed:?}");
    assert_each_is_used(&coverage.seams());
    assert_eq!(
        coverage.gaps(),
        [],
        "these calls were never disturbed that way"
    );
}
