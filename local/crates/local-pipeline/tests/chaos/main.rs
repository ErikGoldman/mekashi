//! Runs all stages at once and disturbs every call between two processes: errors, crashes, delays,
//! repeated messages and messages in another order. Afterwards nothing may be lost or doubled.
//!
//! It uses the wiring of the real pipeline, and fails if a call between processes was not disturbed
//! in every way. So a new stage or queue is covered without a change here. What the random runs left out gets runs
//! that aim at it.
//!
//! `CHAOS_SEED=7 cargo test -p local-pipeline --test chaos` repeats one run, and a failure says which. `make chaos` makes many
//! more of them, and starts at `CHAOS_FIRST_SEED`. A seed repeats almost everything: the parser runs on
//! a thread of its own and the stages are real processes, so their timing can differ.

mod alerting;
mod detection;
mod forced_orders;
mod investigating;
mod journal;
mod judging;
mod lateness;
mod promotion;
mod repairing;
mod retention;
mod reviewing;
mod scoring;
mod searching;
mod silence;
mod slow_attacks;
mod spending;
mod volumes;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::env;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use async_trait::async_trait;
use budget::CostRecorder;
use decision_programs::built_programs;
use detect::{LatenessChecker, SilenceChecker, SlowAttackFinder, VolumeChecker};
use futures::future::join_all;
use iceberg_tables::TableFiles;
use ingest::{Endpoint, InboxSweeper, KEEP_INBOX_DAYS, OwnLogSender, RawSweeper, Submission};
use local_pipeline::install_local_settings;
use parsers::{ParserPromoter, ParserRepairer};
use pipeline::{Programs, Queues, Seams, Stage, parser_sandbox};
use score::GroupReviewer;
use serde_json::json;
use siem_contracts::decisions::{
    Alerting, Batching, CaseStatusRule, Committing, Decision, DecisionProgram, Detecting,
    InboxCleanup, Investigating, LatenessCheck, ModelSelection, ParserPromotion, Parsing,
    RawRetention, RecordMarking, Repairing, Reviewing, Scoring, SilenceCheck, SlowAttackRule,
    SpendCounter, StageLogic, StageProgram, VolumeCheck,
};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Clock, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::own_logs::{OwnLog, OwnSource, UNSENT_LOGS};
use siem_contracts::raw_object::decompress;
use siem_contracts::settings::{all_records, save_record};
use siem_contracts::table_parts::{TELL_BEFORE_MS, TablePart, open_parts};
use siem_contracts::testing::{
    Aim, Chaos, Coverage, Faults, Faulty, ManualClock, MemoryBlobStore, MemoryKv, MemoryQueue,
    MemorySecrets, MemoryWebhooks, Trouble, test_editor, unpack,
};
use siem_contracts::{
    EnvelopeHeader, Event, Id, ParseFailure, PartsChange, SettingEditor, SnapshotId, SourceId,
    SourceScope, TableName, TidyKind, TidyTask, Timestamp, kv_keys,
};
use storage::testing::MemoryTables;
use storage::{ReplacedFileSweeper, RowWriter, SharedSearches, TableTurns};
use table_rows::{read_events, read_failures};

use alerting::{check_alerting, enable_channels};
use detection::{EventsInMemory, chaos_rules, check_detection, login_line};
use investigate::Investigator;
use investigating::{QueriesInTheLab, check_investigations, waiting_investigations};
use journal::{Journal, Note, Recorded, RecordedHandler, RecordedQueue, part_of};
use judging::{Judge, check_verdicts};
use lateness::{GapsInMemory, check_late_senders, untold_late_senders};
use promotion::{change_a_parser, check_parsers};
use repairing::{check_repairs, waiting_repairs};
use retention::{check_retention, check_unreadable_files, give_up_a_log};
use reviewing::{assign_models, check_reviews, models_in_the_lab, waiting_reviews};
use scoring::check_scoring;
use searching::{check_searches, search_for_something};
use silence::{check_silences, expect_senders};
use slow_attacks::{WeakSignalsInMemory, check_slow_attacks, untold_slow_attacks};
use spending::{check_spending, pay, set_budgets};
use volumes::{VolumesInMemory, check_volumes, untold_volume_changes};

const RUNS: u64 = 200;
/// Some calls, such as the look at the costs of a source that suddenly sends more, happen in few runs. The first hit ends the search.
const TRIES_TO_HIT: u64 = 300;
const STEPS: u32 = 120;
/// A whole day passes at once.
const STEPS_PER_JUMP: u32 = 40;
const FILES_PER_PLAN: usize = 5;
const TRIES_OF_A_MESSAGE: u32 = 20;
/// More would leave less trouble for each of them, and fewer would leave some stages without work.
const WORKING_AT_ONCE: usize = 20;
const TROUBLE_IN: u32 = 20;
const MINUTE_MS: i64 = 60 * 1000;
const HOUR_MS: i64 = 60 * MINUTE_MS;
const DAY_MS: i64 = 24 * HOUR_MS;
const WAIT_FOR_MORE: Duration = Duration::from_secs(10);
/// Also those of the later parts.
const EVENT_FILES: &str = "tables/siem/events";
/// More would only make it less likely that two of them meet.
const PARTS: u64 = 2;
const LARGE_BODY_BYTES: usize = 200_000;
/// Those that count logs.
const STAGES: [&str; 3] = ["ingest", "parse", "detect"];
const SOURCES: [&str; 2] = ["syslog", "cloudtrail"];

/// What outlives every process.
struct World {
    clock: Arc<ManualClock>,
    kv: Arc<MemoryKv>,
    blobs: Arc<MemoryBlobStore>,
    tables: Arc<MemoryTables>,
    queues: Queues<Arc<MemoryQueue>>,
    secrets: Arc<MemorySecrets>,
    webhooks: Arc<MemoryWebhooks>,
    journal: Arc<Journal>,
}

#[derive(Clone, Copy, Debug)]
enum Role {
    Endpoint,
    OwnLogSender,
    Stage(Stage),
    Sweepers,
    SilenceChecker,
    SlowAttackFinder,
    VolumeChecker,
    LatenessChecker,
    GroupReviewer,
    Investigator,
    ParserRepairer,
    /// Makes one file of many small ones.
    TidyPlanner,
    /// A person who looks for something in very many logs.
    Searching,
    /// Anybody who pays for something, such as a model.
    Payer,
    /// A person who changes parsers.
    Promoter,
    /// A person who closes cases.
    Judge,
    /// A person who gives up logs that no parser can read.
    Cleaner,
}

enum Program {
    Endpoint(Endpoint),
    OwnLogSender(OwnLogSender),
    Stage(Stage, Box<dyn Handler>),
    Sweepers(RawSweeper, InboxSweeper, Box<ReplacedFileSweeper>),
    SilenceChecker(SilenceChecker),
    SlowAttackFinder(SlowAttackFinder),
    VolumeChecker(VolumeChecker),
    LatenessChecker(LatenessChecker),
    GroupReviewer(GroupReviewer),
    Investigator(Investigator),
    ParserRepairer(ParserRepairer),
    TidyPlanner(Arc<dyn Queue>),
    Searching(SharedSearches),
    Payer(CostRecorder),
    Promoter(ParserPromoter),
    Judge(Judge),
    Cleaner(Arc<dyn Kv>),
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
    aim: Option<Aim>,
    trouble_in: u32,
    unsent: Vec<Log>,
    /// By record ID.
    acknowledged: HashMap<String, Log>,
    next_number: u64,
}

impl World {
    fn editor(&self) -> SettingEditor<'_> {
        test_editor(&*self.kv, &*self.clock)
    }

    fn new() -> Self {
        // After the newest log, because a log from the future is not stored.
        let start = Timestamp::try_from("2026-01-15T10:30:00.000Z").unwrap();
        let clock = Arc::new(ManualClock::starting_at(&start));
        Self {
            kv: Arc::new(MemoryKv::new(clock.clone())),
            blobs: Arc::default(),
            tables: Arc::default(),
            queues: Queues::new(|_| Arc::default()),
            secrets: Arc::default(),
            webhooks: Arc::default(),
            journal: Arc::default(),
            clock,
        }
    }

    /// What a process gets. Its calls are disturbed.
    fn seams(&self, role: Role, chaos: &Arc<Chaos>) -> Seams {
        Seams {
            kv: disturbed(&self.recorded(&self.kv), chaos, role, "kv"),
            counts: disturbed(&self.kv, chaos, role, "counts"),
            group_notes: disturbed(&self.kv, chaos, role, "group notes"),
            blobs: disturbed(&self.recorded(&self.blobs), chaos, role, "blobs"),
            clock: self.clock.clone(),
            events: disturbed(&self.stored_events(), chaos, role, "events"),
            weak_signals: disturbed(
                &Arc::new(WeakSignalsInMemory(self.tables.clone())),
                chaos,
                role,
                "weak signals",
            ),
            volumes: disturbed(
                &Arc::new(VolumesInMemory(self.tables.clone())),
                chaos,
                role,
                "volumes",
            ),
            gaps: disturbed(
                &Arc::new(GapsInMemory(self.clock.clone())),
                chaos,
                role,
                "gaps",
            ),
            queries: disturbed(
                &Arc::new(QueriesInTheLab::new(self.tables.clone())),
                chaos,
                role,
                "queries",
            ),
            tables: disturbed(&self.recorded(&self.tables), chaos, role, "tables"),
            table_turns: TableTurns::default(),
            rows: RowWriter {
                files: TableFiles {
                    blobs: disturbed(&self.recorded(&self.blobs), chaos, role, "table files"),
                    root: "memory://".to_owned(),
                },
                clock: self.clock.clone(),
            },
            queues: self
                .recorded_queues()
                .map(|name, queue| disturbed(queue, chaos, role, name) as Arc<dyn Queue>),
            secrets: disturbed(&self.secrets, chaos, role, "secrets"),
            webhooks: disturbed(&self.webhooks, chaos, role, "webhooks"),
            model_providers: models_in_the_lab(self, chaos),
            programs: disturbed_programs(chaos, role),
            sandbox: parser_sandbox(env!("CARGO_BIN_EXE_local-pipeline").into()),
            starter_rules: chaos_rules(),
            wait_for_more: WAIT_FOR_MORE,
        }
    }

    fn start(&self, role: Role, chaos: Arc<Chaos>) -> Process {
        let seams = self.seams(role, &chaos);
        let program = match role {
            Role::Endpoint => Program::Endpoint(seams.endpoint()),
            Role::OwnLogSender => Program::OwnLogSender(seams.own_log_sender()),
            Role::Stage(stage) => Program::Stage(stage, stage.start(&seams)),
            Role::SilenceChecker => Program::SilenceChecker(seams.silence_checker()),
            Role::SlowAttackFinder => Program::SlowAttackFinder(seams.slow_attack_finder()),
            Role::VolumeChecker => Program::VolumeChecker(seams.volume_checker()),
            Role::LatenessChecker => Program::LatenessChecker(seams.lateness_checker()),
            Role::GroupReviewer => Program::GroupReviewer(seams.group_reviewer()),
            Role::Investigator => Program::Investigator(seams.investigator()),
            Role::ParserRepairer => Program::ParserRepairer(seams.parser_repairer()),
            Role::TidyPlanner => Program::TidyPlanner(seams.queues.tidy_tasks.clone()),
            Role::Searching => Program::Searching(SharedSearches {
                tasks: seams.queues.search_tasks.clone(),
                clock: self.clock.clone(),
                least_bytes: 0,
                // Each file gets a task of its own.
                task_bytes: 1,
            }),
            Role::Payer => Program::Payer(seams.cost_recorder()),
            Role::Promoter => Program::Promoter(seams.parser_promoter()),
            Role::Judge => Program::Judge(Judge {
                kv: seams.kv.clone(),
                verdicts: seams.queues.verdicts.clone(),
                clock: self.clock.clone(),
            }),
            Role::Cleaner => Program::Cleaner(seams.kv.clone()),
            Role::Sweepers => Program::Sweepers(
                seams.raw_sweeper(),
                seams.inbox_sweeper(),
                Box::new(seams.replaced_file_sweeper()),
            ),
        };
        Process {
            role,
            program,
            chaos,
        }
    }

    fn stored_events(&self) -> Arc<EventsInMemory> {
        Arc::new(EventsInMemory {
            tables: self.tables.clone(),
            blobs: self.blobs.clone(),
        })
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
            accepted: recorded(&self.queues.accepted, |j, body| {
                j.logs.sent(body);
                j.on_the_way.sent(body);
            }),
            announced: recorded(&self.queues.announced, |j, body| {
                j.logs.file_announced(body);
                let file = j.raw_files.announced(body);
                let part = file.reference.table_part;
                j.on_the_way.announced(&file.record_ids(), part);
            }),
            parsed: self.queues.parsed.map(|_, queue| {
                recorded(queue, |j, body| j.commits.of(part_of(body)).asked_for(body))
            }),
            committed: recorded(&self.queues.committed, |j, body| {
                j.commits.of(part_of(body)).announced(body)
            }),
            signals: recorded(&self.queues.signals, |j, body| j.signals.sent(body)),
            alerts: recorded(&self.queues.alerts, |j, body| j.alerts.sent(body)),
            case_requests: recorded(&self.queues.case_requests, |j, body| {
                j.investigations.requested(body)
            }),
            ..self.queues.map(|_, queue| recorded(queue, |_, _| {}))
        }
    }

    async fn visible<T, E: std::fmt::Debug>(
        &self,
        table: TableName,
        read: fn(Vec<u8>) -> Result<Vec<T>, E>,
    ) -> Vec<T> {
        let mut rows = Vec::new();
        for file in self.tables.files(table) {
            let found = read(self.blobs.get(&file.path).await.unwrap()).unwrap();
            rows.extend(found);
        }
        rows
    }
}

fn headers_in(raw_file: &[u8]) -> Vec<EnvelopeHeader> {
    let framed = decompress(raw_file, &sha256(raw_file)).unwrap();
    let records = unpack(&framed).expect("a raw file is never damaged");
    records
        .iter()
        .map(|record| record.envelope_header().unwrap())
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
    let real = Programs::in_folder(&built_programs());
    Programs {
        alerter: disturb_stage(real.alerter, chaos, role),
        batcher: disturb_stage(real.batcher, chaos, role),
        parse_worker: disturb_stage(real.parse_worker, chaos, role),
        committer: disturb_stage(real.committer, chaos, role),
        detector: disturb_stage(real.detector, chaos, role),
        detector_for_trials: real.detector_for_trials,
        look_check: disturb(real.look_check, chaos, role),
        scorer: disturb_stage(real.scorer, chaos, role),
        group_reviewer: disturb_stage(real.group_reviewer, chaos, role),
        investigator: disturb_stage(real.investigator, chaos, role),
        parser_repairer: disturb_stage(real.parser_repairer, chaos, role),
        retention: disturb(real.retention, chaos, role),
        cleanup: disturb(real.cleanup, chaos, role),
        silence_check: disturb(real.silence_check, chaos, role),
        slow_attack: disturb(real.slow_attack, chaos, role),
        volume_check: disturb(real.volume_check, chaos, role),
        lateness_check: disturb(real.lateness_check, chaos, role),
        spend_counter: disturb(real.spend_counter, chaos, role),
        spending_limit: disturb(real.spending_limit, chaos, role),
        record_marker: disturb(real.record_marker, chaos, role),
        parser_promotion: disturb(real.parser_promotion, chaos, role),
        model_choice: disturb(real.model_choice, chaos, role),
        case_status: disturb(real.case_status, chaos, role),
    }
}

/// Also disturbs the last step of a delivery, in which the queue hears what became of the batch.
struct Delivery<'a> {
    handler: &'a dyn Handler,
    chaos: &'a Chaos,
    stage: Stage,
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
                    Stage::Batcher => |j, body| j.logs.finished(body),
                    Stage::EventCommitter(_) => {
                        |j, body| j.commits.of(part_of(body)).finished(body)
                    }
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
            Program::OwnLogSender(sender) => {
                let _ = sender.send_waiting().await;
            }
            Program::SilenceChecker(checker) => {
                let _ = checker.check().await;
            }
            Program::SlowAttackFinder(finder) => {
                let _ = finder.look().await;
            }
            Program::VolumeChecker(checker) => {
                let _ = checker.check().await;
            }
            Program::LatenessChecker(checker) => {
                let _ = checker.check().await;
            }
            Program::TidyPlanner(tasks) => plan_tidying(&**tasks, &world.tables).await,
            Program::Searching(searches) => search_for_something(searches, world).await,
            Program::GroupReviewer(reviewer) => {
                let _ = reviewer.review_waiting().await;
            }
            Program::Investigator(investigator) => {
                let _ = investigator.investigate_waiting().await;
            }
            Program::ParserRepairer(repairer) => {
                let _ = repairer.promoter.apply_settings().await;
                let _ = repairer.repair_waiting().await;
            }
            Program::Payer(recorder) => pay(recorder, &world.journal.payments).await,
            Program::Promoter(promoter) => change_a_parser(promoter).await,
            Program::Judge(judge) => judge.close_a_case(&world.journal).await,
            Program::Cleaner(kv) => give_up_a_log(&**kv, world).await,
            Program::Sweepers(raw, inbox, replaced) => {
                let _ = raw.sweep().await;
                let _ = inbox.sweep().await;
                let _ = replaced.sweep().await;
            }
        }
        None
    }
}

struct Sent {
    record_id: String,
    log: Log,
}

/// The tables in memory know of each file which raw object it is from, so here each merge has only one file.
async fn plan_tidying(tasks: &dyn Queue, tables: &MemoryTables) {
    let merge_and_index = [
        (TidyKind::Merge, TableName::Events),
        (TidyKind::Merge, TableName::ParseFailures),
        (TidyKind::IndexValues, TableName::Events),
    ];
    for (kind, table) in merge_and_index {
        // Those are the ones that others replace at the same time.
        for part in TablePart::all_of(table) {
            let files = tables.files_of_part(part).into_iter();
            for file in files.rev().take(FILES_PER_PLAN) {
                let task = TidyTask {
                    schema_version: 1.try_into().unwrap(),
                    kind,
                    table,
                    table_part: part.part,
                    files: vec![file],
                };
                let _ = tasks.send(&serde_json::to_string(&task).unwrap()).await;
            }
        }
    }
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

/// The logs have a fixed time, and the clock goes on for more than a week.
async fn read_all_of_syslog(kv: &dyn Kv) {
    let setting = r#"{"schema_version":1,"scope":{"kind":"source","source_id":"syslog"},
        "max_hours_late":168,"max_minutes_ahead":10,"otherwise":"use_arrival","current_within_minutes":60}"#;
    let key = kv_keys::event_times(&SourceScope::Source(source("syslog")));
    kv.put_if_absent(&key, setting, None).await.unwrap();
}

/// The reviewer is sometimes less sure, so some parsers of AI go live by themselves and others wait for a person.
async fn let_sure_parsers_go_live(kv: &dyn Kv) {
    let setting = r#"{"schema_version":1,"scope":{"kind":"global"},"automatic_from":"high"}"#;
    let key = kv_keys::parser_acceptance(&SourceScope::Global);
    kv.put_if_absent(&key, setting, None).await.unwrap();
}

async fn unsent_own_logs(world: &World) -> usize {
    let unsent: Vec<OwnLog> = all_records(&*world.kv, UNSENT_LOGS).await.unwrap();
    unsent.len()
}

fn used_stages() -> Vec<Stage> {
    let is_used = |stage: &Stage| match stage {
        Stage::EventCommitter(part)
        | Stage::FailureCommitter(part)
        | Stage::TidyCommitter(part) => u64::from(*part) < PARTS,
        _ => true,
    };
    Stage::all().into_iter().filter(is_used).collect()
}

fn source(name: &str) -> SourceId {
    SourceId::try_from(name).unwrap()
}

impl Run {
    async fn new(plan: &Plan, coverage: Coverage) -> Self {
        let world = World::new();
        install_local_settings(&*world.kv).await.unwrap();
        keep_raw_files_for_a_day(&*world.kv).await;
        read_all_of_syslog(&*world.kv).await;
        let_sure_parsers_go_live(&*world.kv).await;
        expect_senders(&*world.kv).await;
        set_budgets(&world).await;
        enable_channels(&world).await;
        assign_models(&world).await;
        Self {
            world,
            random: fastrand::Rng::with_seed(plan.seed),
            coverage,
            aim: plan.aim.clone(),
            trouble_in: TROUBLE_IN,
            unsent: Vec::new(),
            acknowledged: HashMap::new(),
            next_number: 0,
        }
    }

    fn start(&mut self, role: Role) -> Process {
        let seed = self.random.u64(..);
        let chaos =
            Chaos::new(seed, self.trouble_in, self.coverage.clone()).aimed(self.aim.clone());
        self.world.start(role, Arc::new(chaos))
    }

    /// Two of each, because a deployment can run more than one.
    fn start_all(&mut self) -> Vec<Process> {
        let stages: Vec<Role> = used_stages().into_iter().map(Role::Stage).collect();
        let mut roles = [stages.clone(), stages].concat();
        roles.extend([Role::Endpoint, Role::Endpoint, Role::Sweepers]);
        roles.extend([Role::OwnLogSender, Role::OwnLogSender]);
        roles.extend([Role::SilenceChecker, Role::SilenceChecker]);
        roles.extend([Role::SlowAttackFinder, Role::SlowAttackFinder]);
        roles.extend([Role::VolumeChecker, Role::VolumeChecker]);
        roles.extend([Role::LatenessChecker, Role::LatenessChecker]);
        roles.extend([Role::GroupReviewer, Role::GroupReviewer]);
        roles.extend([Role::Investigator, Role::Investigator]);
        roles.extend([Role::ParserRepairer, Role::ParserRepairer]);
        roles.into_iter().map(|role| self.start(role)).collect()
    }

    async fn disturb(&mut self) {
        let mut processes = self.start_all();
        for role in [
            Role::TidyPlanner,
            Role::Searching,
            Role::Payer,
            Role::Promoter,
            Role::Judge,
            Role::Cleaner,
        ] {
            processes.extend([self.start(role), self.start(role)]);
        }
        for step in 0..STEPS {
            self.world.clock.advance_ms(self.random.i64(0..HOUR_MS));
            // Replaced files are deleted after whole days, while messages about them can still wait.
            if step % STEPS_PER_JUMP == STEPS_PER_JUMP - 1 {
                self.world.clock.advance_ms(DAY_MS);
            }
            self.write_logs();
            // Each gets a raw file of its own, which all later stages have to work on.
            if self.random.u32(0..10) == 0 {
                self.write_own_log().await;
            }
            if self.random.u32(0..10) == 0 {
                self.open_or_close_parts().await;
            }
            for queue in self.world.queues.all() {
                queue.shuffle(&mut self.random);
                if self.random.u32(0..10) == 0 {
                    queue.duplicate_one(&mut self.random);
                }
            }
            self.random.shuffle(&mut processes);
            self.work_together(&mut processes[..WORKING_AT_ONCE]).await;
        }
    }

    /// Without further trouble everything must come to an end.
    async fn recover(&mut self) {
        self.trouble_in = 0;
        self.world.clock.advance_ms(DAY_MS);
        self.resend_what_was_given_up();
        let mut processes = self.start_all();
        let mut is_searched = false;
        for _ in 0..1_000 {
            if self.unsent.is_empty() && self.unfinished().await == 0 {
                if is_searched {
                    return;
                }
                // Now every log is there.
                let searching = self.start(Role::Searching);
                self.work_together(&mut [searching]).await;
                is_searched = true;
            }
            // A group is reviewed again only after a few minutes, and a case is investigated again after an hour.
            self.world.clock.advance_ms(MINUTE_MS);
            for process in processes.chunks_mut(1) {
                self.work_together(process).await;
            }
        }
        panic!("{} things are never finished", self.unfinished().await);
    }

    /// Some stages make up to 40 calls for one message, so with this much trouble a message can fail every time. A stage then
    /// rightly gives it to a person, who sends it again. No stage may give up earlier, or without trouble.
    fn resend_what_was_given_up(&self) {
        for queue in self.world.queues.all() {
            if Arc::ptr_eq(queue, &self.world.queues.announced) {
                continue;
            }
            for message in queue.dead_letters() {
                let is_rightly_given_up = message.attempt >= TRIES_OF_A_MESSAGE;
                assert!(is_rightly_given_up, "given up too early: {message:#?}");
            }
            queue.resend_dead_letters();
        }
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

    async fn unfinished(&self) -> usize {
        let inputs = self.world.queues.all().into_iter();
        inputs.map(|queue| queue.waiting()).sum::<usize>()
            + unsent_own_logs(&self.world).await
            + waiting_reviews(&self.world).await
            + waiting_investigations(&self.world).await
            + waiting_repairs(&self.world).await
            + untold_slow_attacks(&self.world).await
            + untold_volume_changes(&self.world).await
            + untold_late_senders(&self.world).await
    }

    /// All calls of the given processes are mixed with each other.
    async fn work_together(&mut self, processes: &mut [Process]) {
        self.world.journal.on_the_way.next_round();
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

    /// All of them are syslog, so those of another source can be parsed only after a promotion.
    fn write_logs(&mut self) {
        for _ in 0..self.random.usize(0..3) {
            self.next_number += 1;
            let number = self.next_number;
            let line = match self.random.u32(0..4) {
                0..3 => login_line(number, &mut self.random),
                _ => format!("<13>1 2026-01-15T10:00:00Z host app - - - log {number} "),
            };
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

    /// As the scaler does. A batcher can have chosen a part for a file before, and try again after it.
    async fn open_or_close_parts(&mut self) {
        let kv = &*self.world.kv;
        let now_ms = self.world.clock.now().unix_ms().unwrap();
        let mut open = open_parts(kv).await.unwrap();
        open.changes.push(PartsChange {
            since: Timestamp::from_unix_ms(now_ms + TELL_BEFORE_MS).unwrap(),
            last: self.random.u64(0..PARTS).try_into().unwrap(),
        });
        let key = kv_keys::open_parts();
        save_record(kv, &key, &open).await.unwrap();
    }

    /// Nobody has to acknowledge it. It must arrive from the moment on when it is in the KV store.
    async fn write_own_log(&mut self) {
        self.next_number += 1;
        let number = self.next_number;
        let fields = json!({
            "kind": "sign_in", "user": format!("log {number}"), "is_success": true,
        });
        let fields = fields.as_object().unwrap().clone();
        let log = OwnLog::new(OwnSource::Audit, self.world.clock.now(), fields);
        let id = number.to_string();
        let left = log.leave(&*self.world.kv, &id).await.unwrap();
        let record_id = sha256(left.key.sort.as_bytes());
        let log = Log {
            source_id: log.source_id.clone(),
            number,
            body: log.body(),
        };
        self.acknowledged.insert(record_id.to_string(), log);
    }

    async fn check(&self) {
        let not_counted = check_unreadable_files(&self.world);
        for queue in self.world.queues.all() {
            let is_checked = Arc::ptr_eq(queue, &self.world.queues.announced);
            let given_up = queue.dead_letters();
            assert!(
                is_checked || given_up.is_empty(),
                "messages were given up: {given_up:#?}"
            );
        }
        let events = self.world.visible(TableName::Events, read_events).await;
        let failures = self
            .world
            .visible(TableName::ParseFailures, read_failures)
            .await;
        self.check_every_log_arrived(&events, &failures);
        self.check_rows_match_raw_objects(&events, &failures);
        self.check_versions(&events).await;
        self.check_stats(&not_counted);
        self.check_newest_events_were_looked_at(&events).await;
        check_retention(&self.world, &events).await;
        check_detection(&self.world).await;
        check_scoring(&self.world).await;
        check_reviews(&self.world).await;
        check_investigations(&self.world).await;
        check_verdicts(&self.world).await;
        check_silences(&self.world).await;
        check_slow_attacks(&self.world).await;
        check_volumes(&self.world).await;
        check_late_senders(&self.world).await;
        check_spending(&self.world).await;
        check_alerting(&self.world);
        check_parsers(&self.world).await;
        check_repairs(&self.world).await;
        check_searches(&self.world).await;
        self.world.journal.check().await;
    }

    fn check_every_log_arrived(&self, events: &[Event], failures: &[ParseFailure]) {
        let texts: HashMap<&str, &str> = events
            .iter()
            .map(|event| {
                (
                    event.record_id.as_str(),
                    event.ocsf.extra["message"].as_str().unwrap(),
                )
            })
            .collect();
        let failed: HashSet<&str> = failures.iter().map(|f| f.record_id.as_str()).collect();
        let given_up = self.world.journal.raw_files.given_up();
        assert!(!self.acknowledged.is_empty());
        for (record_id, log) in &self.acknowledged {
            let number = log.number;
            if let Some(text) = texts.get(record_id.as_str()) {
                let is_same = text.starts_with(&format!("log {number}"))
                    || text.contains(&format!(" port {number} "));
                assert!(is_same, "log {number}: {text}");
            } else {
                assert_eq!(*log.source_id, *"cloudtrail", "log {number} was lost");
                let is_known = failed.contains(record_id.as_str()) || given_up.contains(record_id);
                assert!(is_known, "log {number} was lost");
            }
        }
    }

    /// A sender that repeats a request can put a record into one raw object twice, or into two of
    /// them. Queries hide the copies. Storage must not add any of its own, and must not drop any. A record
    /// is an event or a failure and never both, also after a parser was repaired.
    fn check_rows_match_raw_objects(&self, events: &[Event], failures: &[ParseFailure]) {
        let given_up = self.world.journal.raw_files.given_up();
        let mut stored: HashMap<&str, Vec<&str>> = HashMap::new();
        for event in events {
            let records = stored.entry(&event.raw_object_id).or_default();
            records.push(&event.record_id);
        }
        for failure in failures {
            let records = stored.entry(&failure.raw_object_id).or_default();
            records.push(&failure.record_id);
        }
        for file in self.world.journal.raw_files.all() {
            let raw_object_id = &file.reference.raw_object_id;
            let Some(mut stored) = stored.remove(raw_object_id.as_str()) else {
                continue;
            };
            let mut records = file.record_ids();
            stored.sort_unstable();
            records.sort_unstable();
            // Its raw file can go while a newer parser is on its way. The old failure then stays beside the event.
            if records.iter().any(|it| given_up.contains(it)) {
                stored.dedup();
                records.dedup();
            }
            assert_eq!(stored, records, "{raw_object_id:?}");
        }
        assert!(stored.is_empty(), "rows of an unknown raw object");
    }

    /// Everything that a parser wrote was announced in the end, or parsed again by a newer one. The newest
    /// can have no events, because after a rollback a parser can read less.
    async fn check_versions(&self, events: &[Event]) {
        let given_up = self.world.journal.raw_files.given_up();
        let mut newest = HashMap::new();
        for (_, item) in self.committed_items() {
            let raw_object_id = item["raw_object_id"].as_str().unwrap().to_owned();
            newest.insert(raw_object_id, item["promotion_seq"].as_u64().unwrap());
        }
        for event in events {
            assert_eq!(event.promotion_seq, newest[event.raw_object_id.as_str()]);
        }
        let page = self.world.blobs.list(EVENT_FILES, None, usize::MAX);
        for path in page.await.unwrap().paths {
            for event in read_events(self.world.blobs.get(&path).await.unwrap()).unwrap() {
                // Its raw file can be gone before the parser tries again after a crash.
                if given_up.contains(event.record_id.as_str()) {
                    continue;
                }
                let newest = newest[event.raw_object_id.as_str()];
                assert!(event.promotion_seq <= newest, "not the newest parser");
            }
        }
    }

    /// What the commits to the events table say about themselves, the oldest first.
    fn committed_items(&self) -> Vec<(SnapshotId, serde_json::Value)> {
        let parts = TablePart::all_of(TableName::Events).into_iter();
        let commits = parts.flat_map(|part| self.world.tables.history(part));
        let items = commits.flat_map(|commit| {
            let snapshot_id = commit.snapshot_id;
            let items = commit.items.into_iter();
            items.map(move |item| (snapshot_id.clone(), item))
        });
        items.collect()
    }

    /// A stage can stop between its result and its count. The retry then counts the log, but maybe in
    /// another raw object or for a newer parser. It cannot count the logs of a file that is deleted by then.
    fn check_stats(&self, not_counted: &HashSet<Id>) {
        let rows = self
            .world
            .tables
            .rows(TablePart::first_of(TableName::StageStats));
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
        for file in self.world.journal.raw_files.all() {
            let raw_object_id = &file.reference.raw_object_id;
            for record_id in file.record_ids() {
                for stage in STAGES {
                    if counted.contains(&(stage, raw_object_id))
                        || stage == "parse" && not_counted.contains(raw_object_id)
                    {
                        counted_logs.insert((stage, record_id.clone()));
                    }
                }
            }
        }
        for (record_id, log) in &self.acknowledged {
            // A log that cannot be parsed gives Detection nothing to look at.
            let is_parsed = *log.source_id == *"syslog";
            let stages = if is_parsed { &STAGES[..] } else { &STAGES[..2] };
            for stage in stages {
                let is_counted = counted_logs.contains(&(stage, record_id.clone()));
                assert!(is_counted, "{stage} did not count log {}", log.number);
            }
        }
    }

    /// Detection looked at the snapshot that holds the events of each raw object.
    async fn check_newest_events_were_looked_at(&self, events: &[Event]) {
        let rows = self
            .world
            .tables
            .rows(TablePart::first_of(TableName::StageStats));
        let looked_at = rows.iter().filter(|row| row["stage"] == "detect");
        let looked_at: HashSet<&str> = looked_at
            .map(|row| row["stat_id"].as_str().unwrap())
            .collect();
        let mut newest = BTreeMap::new();
        for (snapshot_id, item) in self.committed_items() {
            let raw_object_id = item["raw_object_id"].as_str().unwrap().to_owned();
            newest.insert(raw_object_id, snapshot_id.to_string());
        }
        let with_events: BTreeSet<&str> = events.iter().map(|e| e.raw_object_id.as_str()).collect();
        for raw_object_id in with_events {
            let expected = format!("{raw_object_id}-{}", newest[raw_object_id]);
            assert!(
                looked_at.contains(&*expected),
                "nobody looked at {expected}"
            );
        }
    }
}

/// What a run does is almost completely clear from this.
#[derive(Clone)]
struct Plan {
    seed: u64,
    aim: Option<Aim>,
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CHAOS_SEED={}", self.seed)?;
        match &self.aim {
            Some(Aim { seam, trouble, .. }) => write!(f, " CHAOS_AIM='{trouble:?} {seam}'"),
            None => Ok(()),
        }
    }
}

/// What the sweepers of a run deleted.
struct Deleted {
    raw_files: usize,
    event_files: usize,
}

fn run(plan: &Plan, coverage: &Coverage) -> Deleted {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let mut run = Run::new(plan, coverage.clone()).await;
        run.disturb().await;
        run.recover().await;
        run.clean_up().await;
        run.check().await;
        let journal = &run.world.journal;
        journal.event_files.check(&run.world.tables);
        let files = journal.raw_files.all();
        Deleted {
            raw_files: files.iter().filter(|file| file.is_deleted).count(),
            event_files: journal.event_files.deleted_count(),
        }
    })
}

/// A call that no run makes would otherwise go unnoticed.
fn assert_each_is_used(seams: &[String]) {
    let queues = Queues::new(|name| format!("to {name}: queue.send"));
    let queues = used_stages()
        .into_iter()
        .map(|stage| stage.input(&queues).clone());
    let programs = [
        RawRetention::PROGRAM,
        InboxCleanup::PROGRAM,
        Alerting::PROGRAM,
        Batching::PROGRAM,
        Parsing::PROGRAM,
        Committing::PROGRAM,
        Detecting::PROGRAM,
        Scoring::PROGRAM,
        Reviewing::PROGRAM,
        Investigating::PROGRAM,
        Repairing::PROGRAM,
        ModelSelection::PROGRAM,
        CaseStatusRule::PROGRAM,
        SilenceCheck::PROGRAM,
        SlowAttackRule::PROGRAM,
        VolumeCheck::PROGRAM,
        LatenessCheck::PROGRAM,
        SpendCounter::PROGRAM,
        RecordMarking::PROGRAM,
        ParserPromotion::PROGRAM,
    ];
    let programs = programs.map(|name| format!("to program: {name}"));
    let deletion = ["to blobs: blob.delete".to_owned()];
    for expected in queues.chain(programs).chain(deletion) {
        // A queue can also get many messages in one call.
        let is_used = seams.iter().any(|seam| seam.contains(&expected));
        assert!(is_used, "no run has a call {expected}");
    }
}

fn number_from(variable: &str) -> Option<u64> {
    let text = env::var(variable).ok()?;
    Some(text.parse().expect("a number"))
}

fn aim_from(variable: &str) -> Option<Aim> {
    let text = env::var(variable).ok()?;
    let (trouble, seam) = text.split_once(' ').expect("a trouble and a call");
    let trouble = Trouble::ALL
        .into_iter()
        .find(|known| format!("{known:?}") == trouble);
    Some(Aim::new(
        seam.to_owned(),
        trouble.expect("a known kind of trouble"),
    ))
}

#[derive(Default)]
struct Outcome {
    coverage: Coverage,
    deleted_raw_files: AtomicUsize,
    deleted_event_files: AtomicUsize,
    failed: Mutex<Vec<String>>,
}

impl Outcome {
    fn try_plan(&self, plan: &Plan) {
        match catch_unwind(AssertUnwindSafe(|| run(plan, &self.coverage))) {
            Ok(deleted) => {
                let (raw, events) = (deleted.raw_files, deleted.event_files);
                self.deleted_raw_files.fetch_add(raw, Ordering::Relaxed);
                self.deleted_event_files
                    .fetch_add(events, Ordering::Relaxed);
            }
            Err(_) => self.failed.lock().unwrap().push(plan.to_string()),
        }
    }

    fn assert_all_passed(&self) {
        let failed = self.failed.lock().unwrap();
        assert!(failed.is_empty(), "repeat one with {failed:#?}");
    }
}

fn for_each_in_parallel<T: Sync>(jobs: &[T], work: impl Fn(&T) + Sync) {
    let next = AtomicUsize::new(0);
    let threads = thread::available_parallelism().map_or(4, |count| count.get().min(16));
    thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| {
                while let Some(job) = jobs.get(next.fetch_add(1, Ordering::Relaxed)) {
                    work(job);
                }
            });
        }
    });
}

#[test]
fn nothing_is_lost_or_doubled_whatever_goes_wrong_between_processes() {
    let outcome = Outcome::default();
    if let Some(seed) = number_from("CHAOS_SEED") {
        let aim = aim_from("CHAOS_AIM");
        run(&Plan { seed, aim }, &outcome.coverage);
        return;
    }
    let runs = number_from("CHAOS_RUNS").unwrap_or(RUNS);
    let first_seed = number_from("CHAOS_FIRST_SEED").unwrap_or(0);
    let seeds: Vec<u64> = (first_seed..first_seed + runs).collect();
    for_each_in_parallel(&seeds, |&seed| outcome.try_plan(&Plan { seed, aim: None }));
    outcome.assert_all_passed();
    for (deleted, kind) in [
        (&outcome.deleted_raw_files, "raw file"),
        (&outcome.deleted_event_files, "file of events"),
    ] {
        let count = deleted.load(Ordering::Relaxed);
        assert_ne!(count, 0, "no run deleted a {kind}");
    }
    assert_each_is_used(&outcome.coverage.seams());

    let gaps = outcome.coverage.gaps().into_iter();
    let missed: Vec<(String, Trouble)> = gaps
        .flat_map(|(seam, troubles)| troubles.into_iter().map(move |it| (seam.clone(), it)))
        .collect();
    for_each_in_parallel(&missed, |(seam, trouble)| {
        for seed in first_seed..first_seed + TRIES_TO_HIT {
            let aim = Aim::new(seam.clone(), *trouble);
            let plan = Plan {
                seed,
                aim: Some(aim.clone()),
            };
            outcome.try_plan(&plan);
            if aim.has_hit() {
                return;
            }
        }
    });
    outcome.assert_all_passed();
    assert_eq!(
        outcome.coverage.gaps(),
        [],
        "these calls were never disturbed that way"
    );
}
