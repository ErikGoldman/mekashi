use serde::Deserialize;
use siem_contracts::interfaces::Handler;

use crate::seams::{Queues, Seams};

/// A stage that takes its work from a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Stage {
    Batcher,
    ParseWorker,
    EventCommitter,
    RecordMarker,
    FailureCommitter,
    Detector,
    SignalCommitter,
    EntityCommitter,
    Scorer,
    CaseOpener,
    CaseIntake,
    VerdictRecorder,
    ReviewCommitter,
    CaseCommitter,
    CostCounter,
    CostCommitter,
    AlertSender,
    StatCommitter,
    TidyWorker,
    TidyCommitter,
}

impl Stage {
    /// In the order in which data moves through them.
    pub const ALL: [Self; 20] = [
        Self::Batcher,
        Self::ParseWorker,
        Self::EventCommitter,
        Self::RecordMarker,
        Self::FailureCommitter,
        Self::Detector,
        Self::SignalCommitter,
        Self::EntityCommitter,
        Self::Scorer,
        Self::CaseOpener,
        Self::CaseIntake,
        Self::VerdictRecorder,
        Self::ReviewCommitter,
        Self::CaseCommitter,
        Self::CostCounter,
        Self::CostCommitter,
        Self::AlertSender,
        Self::StatCommitter,
        Self::TidyWorker,
        Self::TidyCommitter,
    ];

    pub fn start(self, seams: &Seams) -> Box<dyn Handler> {
        match self {
            Self::Batcher => Box::new(seams.batcher()),
            Self::ParseWorker => Box::new(seams.parse_worker()),
            Self::EventCommitter => Box::new(seams.event_committer()),
            Self::RecordMarker => Box::new(seams.record_marker()),
            Self::FailureCommitter => Box::new(seams.failure_committer()),
            Self::Detector => Box::new(seams.detector()),
            Self::SignalCommitter => Box::new(seams.signal_committer()),
            Self::EntityCommitter => Box::new(seams.entity_committer()),
            Self::Scorer => Box::new(seams.scorer()),
            Self::CaseOpener => Box::new(seams.case_opener()),
            Self::CaseIntake => Box::new(seams.case_intake()),
            Self::VerdictRecorder => Box::new(seams.verdict_recorder()),
            Self::ReviewCommitter => Box::new(seams.review_committer()),
            Self::CaseCommitter => Box::new(seams.case_committer()),
            Self::CostCounter => Box::new(seams.cost_counter()),
            Self::CostCommitter => Box::new(seams.cost_committer()),
            Self::AlertSender => Box::new(seams.alert_sender()),
            Self::StatCommitter => Box::new(seams.stat_committer()),
            Self::TidyWorker => Box::new(seams.tidy_worker()),
            Self::TidyCommitter => Box::new(seams.tidy_committer()),
        }
    }

    pub fn input<Q>(self, queues: &Queues<Q>) -> &Q {
        match self {
            Self::Batcher => &queues.accepted,
            Self::ParseWorker => &queues.announced,
            Self::EventCommitter => &queues.parsed,
            Self::RecordMarker => &queues.stored,
            Self::FailureCommitter => &queues.failures,
            Self::Detector => &queues.committed,
            Self::SignalCommitter => &queues.signal_rows,
            Self::EntityCommitter => &queues.entity_rows,
            Self::Scorer => &queues.signals,
            Self::CaseOpener => &queues.escalations,
            Self::CaseIntake => &queues.case_requests,
            Self::VerdictRecorder => &queues.verdicts,
            Self::ReviewCommitter => &queues.group_reviews,
            Self::CaseCommitter => &queues.case_history,
            Self::CostCounter => &queues.costs,
            Self::CostCommitter => &queues.cost_rows,
            Self::AlertSender => &queues.alerts,
            Self::StatCommitter => &queues.stats,
            Self::TidyWorker => &queues.tidy_tasks,
            Self::TidyCommitter => &queues.tidied,
        }
    }

    /// Also when as much was spent as a person allowed. Then logs are still stored, and people still hear of what was found.
    pub fn goes_on_at_the_limit(self) -> bool {
        matches!(self, Self::Batcher | Self::RecordMarker | Self::AlertSender)
    }

    /// A raw object can hold many records, so those that read one take few at a time. A channel can take
    /// until its time limit, and must not hold up other alerts for longer. A committer takes as many as it can get, because
    /// a table can have only one commit at a time. The batcher does so too, because few large files cost all later stages
    /// less than many small ones. What can be large, such as a signal, comes 1,000 at a time, so that it fits into memory.
    pub fn max_batch(self) -> usize {
        match self {
            Self::ParseWorker => 4,
            // All rows of a merge are in memory at once.
            Self::AlertSender | Self::TidyWorker => 1,
            Self::EventCommitter | Self::FailureCommitter | Self::StatCommitter => 10_000,
            Self::Batcher
            | Self::SignalCommitter
            | Self::EntityCommitter
            | Self::ReviewCommitter
            | Self::CaseCommitter
            | Self::CostCommitter
            | Self::TidyCommitter => 1_000,
            _ => 100,
        }
    }
}
