use std::sync::Arc;

use ingest::{Batcher, Endpoint, InboxSweeper, RawSweeper, RawWriter};
use parsers::{CompiledParsers, ParseWorker};
use siem_contracts::decisions::{
    BatchDisposition, BatchSplit, CommitPlanner, DecisionProgram, InboxCleanup, ParseAccounting,
    RawRetention, RecordFraming,
};
use siem_contracts::interfaces::{BlobStore, Clock, Kv, Queue};
use siem_contracts::testing::{
    UnverifiedAccounting, UnverifiedCommitPlanner, UnverifiedDisposition, UnverifiedFraming,
    UnverifiedInboxCleanup, UnverifiedRetention, UnverifiedSplit,
};
use siem_contracts::{StageStat, StagedFile, TableName};
use storage::{AppendCommitter, EventCommitter, Tables};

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
    pub retention: Arc<dyn DecisionProgram<RawRetention>>,
    pub cleanup: Arc<dyn DecisionProgram<InboxCleanup>>,
    pub framing: Arc<dyn DecisionProgram<RecordFraming>>,
    pub split: Arc<dyn DecisionProgram<BatchSplit>>,
    pub accounting: Arc<dyn DecisionProgram<ParseAccounting>>,
    pub planner: Arc<dyn DecisionProgram<CommitPlanner>>,
    pub disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
}

impl Programs {
    /// Not the proved ones, so that the pipeline runs without the Rattle compiler.
    pub fn stand_ins() -> Self {
        Self {
            retention: Arc::new(UnverifiedRetention),
            cleanup: Arc::new(UnverifiedInboxCleanup),
            framing: Arc::new(UnverifiedFraming),
            split: Arc::new(UnverifiedSplit),
            accounting: Arc::new(UnverifiedAccounting),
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
            writer: RawWriter {
                kv: self.kv.clone(),
                blobs: self.blobs.clone(),
                announcements: self.queues.announced.clone(),
                stats: self.queues.stats.clone(),
                framing: self.programs.framing.clone(),
            },
            split: self.programs.split.clone(),
            disposition: self.programs.disposition.clone(),
        }
    }

    pub fn parse_worker(&self) -> ParseWorker {
        ParseWorker {
            kv: self.kv.clone(),
            blobs: self.blobs.clone(),
            parsed: self.queues.parsed.clone(),
            staged_files: self.queues.staged_files.clone(),
            stats: self.queues.stats.clone(),
            framing: self.programs.framing.clone(),
            accounting: self.programs.accounting.clone(),
            disposition: self.programs.disposition.clone(),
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
