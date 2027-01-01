use std::str::FromStr;

use serde::Deserialize;
use siem_contracts::interfaces::Handler;
use siem_contracts::table_parts::{PartNumber, name_of_part};

use crate::seams::{Queues, Seams};

/// A stage that takes its work from a queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Stage {
    Batcher,
    ParseWorker,
    EventCommitter(PartNumber),
    RecordMarker,
    FailureCommitter(PartNumber),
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
    TidyCommitter(PartNumber),
    Searcher,
}

impl Stage {
    /// In the order in which data moves through them.
    pub fn all() -> Vec<Self> {
        let of_each_part = |stage: fn(PartNumber) -> Self| PartNumber::all().map(stage).collect();
        [
            vec![Self::Batcher, Self::ParseWorker],
            of_each_part(Self::EventCommitter),
            vec![Self::RecordMarker],
            of_each_part(Self::FailureCommitter),
            vec![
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
            ],
            of_each_part(Self::TidyCommitter),
            vec![Self::Searcher],
        ]
        .concat()
    }

    /// As a person writes it in a command, such as `batcher` or `event-committer-3`.
    pub fn name(self) -> String {
        match self {
            Self::Batcher => "batcher".into(),
            Self::ParseWorker => "parse-worker".into(),
            Self::EventCommitter(part) => name_of_part("event-committer", '-', part),
            Self::RecordMarker => "record-marker".into(),
            Self::FailureCommitter(part) => name_of_part("failure-committer", '-', part),
            Self::Detector => "detector".into(),
            Self::SignalCommitter => "signal-committer".into(),
            Self::EntityCommitter => "entity-committer".into(),
            Self::Scorer => "scorer".into(),
            Self::CaseOpener => "case-opener".into(),
            Self::CaseIntake => "case-intake".into(),
            Self::VerdictRecorder => "verdict-recorder".into(),
            Self::ReviewCommitter => "review-committer".into(),
            Self::CaseCommitter => "case-committer".into(),
            Self::CostCounter => "cost-counter".into(),
            Self::CostCommitter => "cost-committer".into(),
            Self::AlertSender => "alert-sender".into(),
            Self::StatCommitter => "stat-committer".into(),
            Self::TidyWorker => "tidy-worker".into(),
            Self::TidyCommitter(part) => name_of_part("tidy-committer", '-', part),
            Self::Searcher => "searcher".into(),
        }
    }

    pub fn start(self, seams: &Seams) -> Box<dyn Handler> {
        match self {
            Self::Batcher => Box::new(seams.batcher()),
            Self::ParseWorker => Box::new(seams.parse_worker()),
            Self::EventCommitter(part) => Box::new(seams.event_committer(part)),
            Self::RecordMarker => Box::new(seams.record_marker()),
            Self::FailureCommitter(part) => Box::new(seams.failure_committer(part)),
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
            Self::TidyCommitter(_) => Box::new(seams.tidy_committer()),
            Self::Searcher => Box::new(seams.searcher()),
        }
    }

    pub fn input<Q>(self, queues: &Queues<Q>) -> &Q {
        match self {
            Self::Batcher => &queues.accepted,
            Self::ParseWorker => &queues.announced,
            Self::EventCommitter(part) => queues.parsed.of(part),
            Self::RecordMarker => &queues.stored,
            Self::FailureCommitter(part) => queues.failures.of(part),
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
            Self::TidyCommitter(part) => queues.tidied.of(part),
            Self::Searcher => &queues.search_tasks,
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
            // All rows of a merge are in memory at once, and a searcher reads many files.
            Self::AlertSender | Self::TidyWorker | Self::Searcher => 1,
            Self::EventCommitter(_) | Self::FailureCommitter(_) | Self::StatCommitter => 10_000,
            Self::Batcher
            | Self::SignalCommitter
            | Self::EntityCommitter
            | Self::ReviewCommitter
            | Self::CaseCommitter
            | Self::CostCommitter
            | Self::TidyCommitter(_) => 1_000,
            _ => 100,
        }
    }
}

impl FromStr for Stage {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, String> {
        let stage = Self::all().into_iter().find(|stage| stage.name() == name);
        stage.ok_or_else(|| format!("there is no stage {name}"))
    }
}

impl TryFrom<String> for Stage {
    type Error = String;

    fn try_from(name: String) -> Result<Self, String> {
        name.parse()
    }
}
