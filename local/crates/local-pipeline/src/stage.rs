use siem_contracts::interfaces::Handler;

use crate::seams::{Queues, Seams};

/// A stage that takes its work from a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalStage {
    Batcher,
    ParseWorker,
    EventCommitter,
    FailureCommitter,
    StatCommitter,
}

impl LocalStage {
    /// In the order in which data moves through them.
    pub const ALL: [Self; 5] = [
        Self::Batcher,
        Self::ParseWorker,
        Self::EventCommitter,
        Self::FailureCommitter,
        Self::StatCommitter,
    ];

    pub fn start(self, seams: &Seams) -> Box<dyn Handler> {
        match self {
            Self::Batcher => Box::new(seams.batcher()),
            Self::ParseWorker => Box::new(seams.parse_worker()),
            Self::EventCommitter => Box::new(seams.event_committer()),
            Self::FailureCommitter => Box::new(seams.failure_committer()),
            Self::StatCommitter => Box::new(seams.stat_committer()),
        }
    }

    pub fn input<Q>(self, queues: &Queues<Q>) -> &Q {
        match self {
            Self::Batcher => &queues.accepted,
            Self::ParseWorker => &queues.announced,
            Self::EventCommitter => &queues.parsed,
            Self::FailureCommitter => &queues.staged_files,
            Self::StatCommitter => &queues.stats,
        }
    }

    /// A raw object can hold many records, so the parse worker takes few at a time.
    pub fn max_batch(self) -> usize {
        match self {
            Self::ParseWorker => 4,
            _ => 100,
        }
    }
}
