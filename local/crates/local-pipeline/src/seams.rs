use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use decision_programs::ProgramClient;
use ingest::{Batcher, Endpoint, InboxSweeper, RawSweeper};
use parsers::{CompiledParsers, ParseWorker};
use siem_contracts::decisions::{
    BatchDisposition, Batching, CommitPlanner, DecisionProgram, InboxCleanup, Parsing,
    RawRetention, StageProgram,
};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, Queue};
use siem_contracts::testing::{
    UnverifiedCommitPlanner, UnverifiedDisposition, UnverifiedInboxCleanup, UnverifiedRetention,
};
use siem_contracts::{StageStat, StagedFile, TableName};
use storage::{AppendCommitter, EventCommitter, Tables};

const PROGRAM_TIME_LIMIT: Duration = Duration::from_secs(30);

/// Everything through which the stages reach other processes. The chaos test disturbs each of
/// them, so a stage must not get anything else from outside.
#[derive(Clone)]
pub struct Seams {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub clock: Arc<dyn Clock>,
    pub tables: Arc<dyn Tables>,
    pub queues: Queues<Arc<dyn Queue>>,
    pub programs: Programs,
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
    /// From the parse worker to the failure committer.
    pub staged_files: Q,
    /// From every stage to the stat committer.
    pub stats: Q,
    /// From the event committer to Detections, which does not exist yet.
    pub committed: Q,
}

impl<Q> Queues<Q> {
    pub fn new(mut create: impl FnMut(&str) -> Q) -> Self {
        Self {
            accepted: create("accepted"),
            announced: create("parse"),
            parsed: create("parsed"),
            staged_files: create("staged_files"),
            stats: create("stats"),
            committed: create("committed"),
        }
    }

    /// Makes another kind of queue from each one and its name.
    pub fn map<R>(&self, mut convert: impl FnMut(&str, &Q) -> R) -> Queues<R> {
        Queues {
            accepted: convert("accepted", &self.accepted),
            announced: convert("parse", &self.announced),
            parsed: convert("parsed", &self.parsed),
            staged_files: convert("staged_files", &self.staged_files),
            stats: convert("stats", &self.stats),
            committed: convert("committed", &self.committed),
        }
    }

    pub fn all(&self) -> [&Q; 6] {
        let Self {
            accepted,
            announced,
            parsed,
            staged_files,
            stats,
            committed,
        } = self;
        [accepted, announced, parsed, staged_files, stats, committed]
    }
}

#[derive(Clone)]
pub struct Programs {
    pub batcher: Arc<dyn StageProgram<Batching>>,
    pub parse_worker: Arc<dyn StageProgram<Parsing>>,
    pub retention: Arc<dyn DecisionProgram<RawRetention>>,
    pub cleanup: Arc<dyn DecisionProgram<InboxCleanup>>,
    pub planner: Arc<dyn DecisionProgram<CommitPlanner>>,
    pub disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
}

impl Programs {
    /// The proved programs that run a stage, which have no second version in Rust, and stand-ins for those
    /// that only decide. `folder` has what Bazel built.
    pub fn with_stand_ins(folder: &Path) -> Self {
        Self {
            batcher: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            parse_worker: Arc::new(ProgramClient::of_stage(folder, PROGRAM_TIME_LIMIT)),
            retention: Arc::new(UnverifiedRetention),
            cleanup: Arc::new(UnverifiedInboxCleanup),
            planner: Arc::new(UnverifiedCommitPlanner),
            disposition: Arc::new(UnverifiedDisposition),
        }
    }
}

impl Seams {
    pub fn endpoint(&self) -> Endpoint {
        Endpoint {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            queue: self.queues.accepted.clone(),
            clock: self.clock.clone(),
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
            parsed: self.queues.parsed.clone(),
            staged_files: self.queues.staged_files.clone(),
            stats: self.queues.stats.clone(),
            program: self.programs.parse_worker.clone(),
            compiled: CompiledParsers::default(),
        }
    }

    pub fn event_committer(&self) -> EventCommitter {
        EventCommitter::new(
            self.tables.clone(),
            self.programs.planner.clone(),
            self.programs.disposition.clone(),
            self.queues.committed.clone(),
        )
    }

    pub fn failure_committer(&self) -> AppendCommitter<StagedFile> {
        AppendCommitter::new(
            self.tables.clone(),
            TableName::ParseFailures,
            self.programs.disposition.clone(),
        )
    }

    pub fn stat_committer(&self) -> AppendCommitter<StageStat> {
        AppendCommitter::new(
            self.tables.clone(),
            TableName::StageStats,
            self.programs.disposition.clone(),
        )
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
