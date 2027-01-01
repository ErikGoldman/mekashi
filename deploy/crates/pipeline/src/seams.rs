use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use budget::{CostCounter, CostRecorder, SpendingLimit};
use console::AlertSender;
use decision_programs::ProgramClient;
use detect::{
    ArrivalGaps, Arrivals, Detector, LatenessChecker, Rule, RuleBook, RuleTrials, SignalOutlet,
    SilenceChecker, SlowAttackFinder, StoredEvents, VolumeChecker, Volumes, WeakSignals,
};
use iceberg_tables::{TablePlace, TablePrograms, TableStore};
use ingest::{Batcher, Endpoint, InboxSweeper, RawSweeper, UploadMemory};
use investigate::{CASE_LIMIT, CaseIntake, Investigator};
use model_gateway::{ModelProvider, RegisteredModels};
use parsers::{
    CompiledParsers, ParseWorker, ParserPromoter, ParserRepairer, RecordMarker, Sandbox,
};
use score::{CaseOpener, CaseStatuses, GroupReviewer, INVESTIGATE_AT, Scorer, VerdictRecorder};
use siem_contracts::decisions::{
    Alerting, Batching, CaseStatusRule, Committing, DecisionProgram, Detecting, InboxCleanup,
    Investigating, LatenessCheck, LookCheck, ModelSelection, ParserPromotion, Parsing,
    RawRetention, RecordMarking, Repairing, Reviewing, Scoring, SilenceCheck, SlowAttackRule,
    SpendCounter, SpendingLimitRule, StageProgram, VolumeCheck,
};
use siem_contracts::interfaces::{
    BlobStore, Clock, Kv, QueryEngine, Queue, RunningCounts, Secrets, Webhooks,
};
use siem_contracts::{
    CaseHistory, CostLogEntry, GroupReview, Signal, SignalEntity, StageStat, SystemClock,
};
use storage::{
    AppendCommitter, EventCommitter, FailureCommitter, IcebergTables, RowWriter, Stores,
    TableTurns, Tables, TidyCommitter, TidyPlanner, TidyWorker,
};

/// For one answer of a proved program.
pub const PROGRAM_TIME_LIMIT: Duration = Duration::from_secs(30);
pub const PARSER_SANDBOX: &str = "parser-sandbox";
const QUERY_TIME_LIMIT: Duration = Duration::from_secs(60);

/// Everything through which the stages reach other processes. The chaos test disturbs each of
/// them, so a stage must not get anything else from outside.
#[derive(Clone)]
pub struct Seams {
    pub kv: Arc<dyn Kv>,
    /// How many events each group of a rule has, and the events themselves.
    pub counts: Arc<dyn RunningCounts>,
    pub group_notes: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
    pub tables: Arc<dyn Tables>,
    /// Writes files where the tables have theirs.
    pub rows: RowWriter,
    /// All who change the tables in this process must share them.
    pub table_turns: TableTurns,
    /// What the tables have, as a query sees it. For trials of new rules.
    pub events: Arc<dyn StoredEvents>,
    pub arrivals: Arc<dyn Arrivals>,
    pub weak_signals: Arc<dyn WeakSignals>,
    pub volumes: Arc<dyn Volumes>,
    pub gaps: Arc<dyn ArrivalGaps>,
    /// For the queries that a model writes.
    pub queries: Arc<dyn QueryEngine>,
    pub queues: Queues<Arc<dyn Queue>>,
    pub secrets: Arc<dyn Secrets>,
    pub webhooks: Arc<dyn Webhooks>,
    /// Whoever runs AI models, by the name that a registered model has for it.
    pub model_providers: BTreeMap<String, Arc<dyn ModelProvider>>,
    pub programs: Programs,
    /// Where parsers run.
    pub sandbox: Sandbox,
    pub starter_rules: Vec<Rule>,
    /// How long a new case waits for more signals before it is investigated.
    pub wait_for_more: Duration,
}

/// One queue for each hand-over between two stages.
#[derive(Clone)]
pub struct Queues<Q> {
    /// From the endpoint to the batcher.
    pub accepted: Q,
    /// From the batcher to the parse worker.
    pub announced: Q,
    /// From the parse worker to the event committer.
    pub parsed: Q,
    /// From the event committer to the failure committer.
    pub failures: Q,
    /// From every stage to the stat committer.
    pub stats: Q,
    /// From the event committer to the detector.
    pub committed: Q,
    /// From the event committer to the record marker.
    pub stored: Q,
    /// From the detector, the cost counter, the investigator, the parser repairer and the model gateway to the alert sender.
    pub alerts: Q,
    /// From the detector to the scorer.
    pub signals: Q,
    /// From the detector to the signal committer.
    pub signal_rows: Q,
    /// From the detector to the entity committer.
    pub entity_rows: Q,
    /// From the scorer and the group reviewer to the review committer.
    pub group_reviews: Q,
    /// From the group reviewer to the case opener.
    pub escalations: Q,
    /// From the scorer, the case intake, the verdict recorder and the investigator to the case committer.
    pub case_history: Q,
    /// From the scorer to the case intake.
    pub case_requests: Q,
    /// From people to the verdict recorder.
    pub verdicts: Q,
    /// From whoever paid for something to the cost counter.
    pub costs: Q,
    /// From the cost counter to the cost committer.
    pub cost_rows: Q,
    /// From the job that looks at the tables to the tidy workers.
    pub tidy_tasks: Q,
    /// From the tidy workers and that job to the tidy committer.
    pub tidied: Q,
}

impl<Q> Queues<Q> {
    pub fn new(mut create: impl FnMut(&str) -> Q) -> Self {
        Self {
            accepted: create("accepted"),
            announced: create("parse"),
            parsed: create("parsed"),
            failures: create("failures"),
            stats: create("stats"),
            committed: create("committed"),
            stored: create("stored"),
            alerts: create("alerts"),
            signals: create("signals"),
            signal_rows: create("signal_rows"),
            entity_rows: create("entity_rows"),
            group_reviews: create("group_reviews"),
            escalations: create("escalations"),
            case_history: create("case_history"),
            case_requests: create("case_requests"),
            verdicts: create("verdicts"),
            costs: create("costs"),
            cost_rows: create("cost_rows"),
            tidy_tasks: create("tidy_tasks"),
            tidied: create("tidied"),
        }
    }

    /// Makes another kind of queue from each one and its name.
    pub fn map<R>(&self, mut convert: impl FnMut(&str, &Q) -> R) -> Queues<R> {
        Queues {
            accepted: convert("accepted", &self.accepted),
            announced: convert("parse", &self.announced),
            parsed: convert("parsed", &self.parsed),
            failures: convert("failures", &self.failures),
            stats: convert("stats", &self.stats),
            committed: convert("committed", &self.committed),
            stored: convert("stored", &self.stored),
            alerts: convert("alerts", &self.alerts),
            signals: convert("signals", &self.signals),
            signal_rows: convert("signal_rows", &self.signal_rows),
            entity_rows: convert("entity_rows", &self.entity_rows),
            group_reviews: convert("group_reviews", &self.group_reviews),
            escalations: convert("escalations", &self.escalations),
            case_history: convert("case_history", &self.case_history),
            case_requests: convert("case_requests", &self.case_requests),
            verdicts: convert("verdicts", &self.verdicts),
            costs: convert("costs", &self.costs),
            cost_rows: convert("cost_rows", &self.cost_rows),
            tidy_tasks: convert("tidy_tasks", &self.tidy_tasks),
            tidied: convert("tidied", &self.tidied),
        }
    }

    pub fn all(&self) -> [&Q; 20] {
        let Self {
            accepted,
            announced,
            parsed,
            failures,
            stats,
            committed,
            stored,
            alerts,
            signals,
            signal_rows,
            entity_rows,
            group_reviews,
            escalations,
            case_history,
            case_requests,
            verdicts,
            costs,
            cost_rows,
            tidy_tasks,
            tidied,
        } = self;
        [
            accepted,
            announced,
            parsed,
            failures,
            stats,
            committed,
            stored,
            alerts,
            signals,
            signal_rows,
            entity_rows,
            group_reviews,
            escalations,
            case_history,
            case_requests,
            verdicts,
            costs,
            cost_rows,
            tidy_tasks,
            tidied,
        ]
    }
}

#[derive(Clone)]
pub struct Programs {
    /// The case intake takes turns with it.
    pub alerter: Arc<dyn StageProgram<Alerting>>,
    pub batcher: Arc<dyn StageProgram<Batching>>,
    pub parse_worker: Arc<dyn StageProgram<Parsing>>,
    /// The committers take turns with it. A table can have only one commit at a time anyway.
    pub committer: Arc<dyn StageProgram<Committing>>,
    pub detector: Arc<dyn StageProgram<Detecting>>,
    pub detector_for_trials: Arc<dyn StageProgram<Detecting>>,
    pub look_check: Arc<dyn DecisionProgram<LookCheck>>,
    /// The case opener takes turns with it.
    pub scorer: Arc<dyn StageProgram<Scoring>>,
    pub group_reviewer: Arc<dyn StageProgram<Reviewing>>,
    pub investigator: Arc<dyn StageProgram<Investigating>>,
    pub parser_repairer: Arc<dyn StageProgram<Repairing>>,
    pub retention: Arc<dyn DecisionProgram<RawRetention>>,
    pub cleanup: Arc<dyn DecisionProgram<InboxCleanup>>,
    pub silence_check: Arc<dyn DecisionProgram<SilenceCheck>>,
    pub slow_attack: Arc<dyn DecisionProgram<SlowAttackRule>>,
    pub volume_check: Arc<dyn DecisionProgram<VolumeCheck>>,
    pub lateness_check: Arc<dyn DecisionProgram<LatenessCheck>>,
    pub spend_counter: Arc<dyn DecisionProgram<SpendCounter>>,
    pub spending_limit: Arc<dyn DecisionProgram<SpendingLimitRule>>,
    pub record_marker: Arc<dyn DecisionProgram<RecordMarking>>,
    pub parser_promotion: Arc<dyn DecisionProgram<ParserPromotion>>,
    pub model_choice: Arc<dyn DecisionProgram<ModelSelection>>,
    pub case_status: Arc<dyn DecisionProgram<CaseStatusRule>>,
}

impl Programs {
    /// `folder` has what Bazel built.
    pub fn in_folder(folder: &Path) -> Self {
        Self {
            alerter: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            batcher: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            parse_worker: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            committer: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            detector: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            detector_for_trials: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            look_check: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            scorer: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            group_reviewer: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            investigator: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            parser_repairer: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            retention: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            cleanup: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            silence_check: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            slow_attack: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            volume_check: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            lateness_check: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            spend_counter: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            spending_limit: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            record_marker: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            parser_promotion: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            model_choice: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
            case_status: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
        }
    }
}

/// `folder` has what Bazel built.
pub fn iceberg_tables(place: TablePlace, folder: &Path) -> IcebergTables {
    let programs = TablePrograms {
        change: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
        search: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
        merge: Arc::new(ProgramClient::of_decision(folder, PROGRAM_TIME_LIMIT)),
    };
    let store = TableStore::new(place, programs, Arc::new(SystemClock));
    IcebergTables::new(store)
}

/// `executable` is the program that asks. It must run [`parsers::run_in_sandbox`] for this argument.
pub fn parser_sandbox(executable: PathBuf) -> Sandbox {
    Sandbox::new(executable, vec![PARSER_SANDBOX.to_owned()])
}

impl Seams {
    pub fn endpoint(&self) -> Endpoint {
        Endpoint {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            queue: self.queues.accepted.clone(),
            clock: self.clock.clone(),
            memory: UploadMemory::default(),
        }
    }

    pub fn batcher(&self) -> Batcher {
        Batcher {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            announcements: self.queues.announced.clone(),
            stats: self.queues.stats.clone(),
            program: self.programs.batcher.clone(),
        }
    }

    pub fn parse_worker(&self) -> ParseWorker {
        ParseWorker {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            rows: self.rows.clone(),
            parsed: self.queues.parsed.clone(),
            stats: self.queues.stats.clone(),
            marker: self.record_marker(),
            program: self.programs.parse_worker.clone(),
            compiled: CompiledParsers::default(),
            sandbox: self.sandbox.clone(),
        }
    }

    pub fn record_marker(&self) -> RecordMarker {
        RecordMarker {
            kv: self.kv.clone(),
            program: self.programs.record_marker.clone(),
        }
    }

    pub fn parser_promoter(&self) -> ParserPromoter {
        ParserPromoter {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            clock: self.clock.clone(),
            announcements: self.queues.announced.clone(),
            parse_worker: self.programs.parse_worker.clone(),
            program: self.programs.parser_promotion.clone(),
            sandbox: self.sandbox.clone(),
        }
    }

    fn stores(&self) -> Stores {
        Stores {
            tables: self.tables.clone(),
            kv: self.kv.clone(),
            turns: self.table_turns.clone(),
        }
    }

    pub fn event_committer(&self) -> EventCommitter {
        EventCommitter::new(
            self.stores(),
            self.programs.committer.clone(),
            self.queues.committed.clone(),
            self.queues.stored.clone(),
            self.queues.failures.clone(),
        )
    }

    pub fn failure_committer(&self) -> FailureCommitter {
        FailureCommitter::new(self.stores(), self.programs.committer.clone())
    }

    pub fn stat_committer(&self) -> AppendCommitter<StageStat> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    /// For the job that looks at the tables.
    pub fn tidy_planner(&self, tables: Arc<IcebergTables>) -> TidyPlanner {
        TidyPlanner::new(
            tables,
            self.queues.tidy_tasks.clone(),
            self.queues.tidied.clone(),
            self.clock.clone(),
        )
    }

    pub fn tidy_worker(&self) -> TidyWorker {
        TidyWorker {
            files: self.rows.files.clone(),
            tidied: self.queues.tidied.clone(),
        }
    }

    pub fn tidy_committer(&self) -> TidyCommitter {
        TidyCommitter {
            stores: self.stores(),
        }
    }

    pub fn rule_book(&self) -> RuleBook {
        RuleBook {
            kv: self.kv.clone(),
            starter: self.starter_rules.clone(),
        }
    }

    pub fn rule_trials(&self) -> RuleTrials {
        RuleTrials {
            events: self.events.clone(),
            clock: self.clock.clone(),
            program: self.programs.detector_for_trials.clone(),
        }
    }

    pub fn detector(&self) -> Detector {
        Detector {
            table_files: self.rows.files.blobs.clone(),
            rules: self.rule_book(),
            counts: self.counts.clone(),
            notes: self.group_notes.clone(),
            alerts: self.queues.alerts.clone(),
            signals: self.queues.signals.clone(),
            signal_rows: self.queues.signal_rows.clone(),
            entity_rows: self.queues.entity_rows.clone(),
            stats: self.queues.stats.clone(),
            clock: self.clock.clone(),
            program: self.programs.detector.clone(),
            look_check: self.programs.look_check.clone(),
        }
    }

    pub fn silence_checker(&self) -> SilenceChecker {
        SilenceChecker {
            kv: self.kv.clone(),
            arrivals: self.arrivals.clone(),
            outlet: self.signal_outlet(),
            clock: self.clock.clone(),
            program: self.programs.silence_check.clone(),
        }
    }

    pub fn slow_attack_finder(&self) -> SlowAttackFinder {
        SlowAttackFinder {
            kv: self.kv.clone(),
            weak_signals: self.weak_signals.clone(),
            outlet: self.signal_outlet(),
            clock: self.clock.clone(),
            program: self.programs.slow_attack.clone(),
        }
    }

    pub fn volume_checker(&self) -> VolumeChecker {
        VolumeChecker {
            kv: self.kv.clone(),
            volumes: self.volumes.clone(),
            outlet: self.signal_outlet(),
            alerts: self.queues.alerts.clone(),
            clock: self.clock.clone(),
            program: self.programs.volume_check.clone(),
        }
    }

    pub fn lateness_checker(&self) -> LatenessChecker {
        LatenessChecker {
            kv: self.kv.clone(),
            gaps: self.gaps.clone(),
            alerts: self.queues.alerts.clone(),
            clock: self.clock.clone(),
            program: self.programs.lateness_check.clone(),
        }
    }

    fn signal_outlet(&self) -> SignalOutlet {
        SignalOutlet {
            signals: self.queues.signals.clone(),
            signal_rows: self.queues.signal_rows.clone(),
            entity_rows: self.queues.entity_rows.clone(),
        }
    }

    pub fn signal_committer(&self) -> AppendCommitter<Signal> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    pub fn entity_committer(&self) -> AppendCommitter<SignalEntity> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    pub fn scorer(&self) -> Scorer {
        Scorer {
            kv: self.kv.clone(),
            reviews: self.queues.group_reviews.clone(),
            case_history: self.queues.case_history.clone(),
            case_requests: self.queues.case_requests.clone(),
            stats: self.queues.stats.clone(),
            clock: self.clock.clone(),
            program: self.programs.scorer.clone(),
            investigate_at: INVESTIGATE_AT,
        }
    }

    pub fn case_opener(&self) -> CaseOpener {
        CaseOpener(self.scorer())
    }

    pub fn group_reviewer(&self) -> GroupReviewer {
        GroupReviewer {
            kv: self.kv.clone(),
            models: Arc::new(self.models()),
            reviews: self.queues.group_reviews.clone(),
            escalations: self.queues.escalations.clone(),
            clock: self.clock.clone(),
            program: self.programs.group_reviewer.clone(),
            investigate_at: INVESTIGATE_AT,
        }
    }

    pub fn case_intake(&self) -> CaseIntake {
        CaseIntake {
            kv: self.kv.clone(),
            clock: self.clock.clone(),
            program: self.programs.alerter.clone(),
            wait_for_more: self.wait_for_more,
            statuses: self.case_statuses(),
        }
    }

    pub fn verdict_recorder(&self) -> VerdictRecorder {
        VerdictRecorder(self.case_statuses())
    }

    fn case_statuses(&self) -> CaseStatuses {
        CaseStatuses {
            kv: self.kv.clone(),
            case_history: self.queues.case_history.clone(),
            clock: self.clock.clone(),
            program: self.programs.case_status.clone(),
        }
    }

    pub fn investigator(&self) -> Investigator {
        Investigator {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            models: Arc::new(self.models()),
            queries: self.queries.clone(),
            case_history: self.queues.case_history.clone(),
            alerts: self.queues.alerts.clone(),
            clock: self.clock.clone(),
            program: self.programs.investigator.clone(),
            case_limit: CASE_LIMIT,
            query_time_limit: QUERY_TIME_LIMIT,
        }
    }

    pub fn parser_repairer(&self) -> ParserRepairer {
        ParserRepairer {
            kv: self.kv.clone(),
            models: Arc::new(self.models()),
            promoter: Arc::new(self.parser_promoter()),
            alerts: self.queues.alerts.clone(),
            clock: self.clock.clone(),
            program: self.programs.parser_repairer.clone(),
        }
    }

    /// For everybody who asks an AI model.
    pub fn models(&self) -> RegisteredModels {
        RegisteredModels {
            kv: self.kv.clone(),
            secrets: self.secrets.clone(),
            providers: self.model_providers.clone(),
            program: self.programs.model_choice.clone(),
            budget: Arc::new(self.cost_recorder()),
            alerts: self.queues.alerts.clone(),
            clock: self.clock.clone(),
        }
    }

    pub fn review_committer(&self) -> AppendCommitter<GroupReview> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    pub fn case_committer(&self) -> AppendCommitter<CaseHistory> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    /// For everybody who pays for something.
    pub fn cost_recorder(&self) -> CostRecorder {
        CostRecorder {
            costs: self.queues.costs.clone(),
            clock: self.clock.clone(),
        }
    }

    pub fn cost_counter(&self) -> CostCounter {
        CostCounter {
            kv: self.kv.clone(),
            alerts: self.queues.alerts.clone(),
            cost_rows: self.queues.cost_rows.clone(),
            clock: self.clock.clone(),
            program: self.programs.spend_counter.clone(),
            limit: self.spending_limit(),
        }
    }

    /// For whoever runs the stages.
    pub fn spending_limit(&self) -> SpendingLimit {
        SpendingLimit {
            kv: self.kv.clone(),
            clock: self.clock.clone(),
            program: self.programs.spending_limit.clone(),
        }
    }

    pub fn cost_committer(&self) -> AppendCommitter<CostLogEntry> {
        AppendCommitter::new(self.stores(), self.programs.committer.clone())
    }

    pub fn alert_sender(&self) -> AlertSender {
        AlertSender {
            kv: self.kv.clone(),
            secrets: self.secrets.clone(),
            webhooks: self.webhooks.clone(),
            clock: self.clock.clone(),
            program: self.programs.alerter.clone(),
        }
    }

    pub fn raw_sweeper(&self) -> RawSweeper {
        RawSweeper {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            clock: self.clock.clone(),
            retention: self.programs.retention.clone(),
        }
    }

    pub fn inbox_sweeper(&self) -> InboxSweeper {
        InboxSweeper {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            clock: self.clock.clone(),
            cleanup: self.programs.cleanup.clone(),
        }
    }
}
