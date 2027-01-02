//! Writes down what really happened between processes, below all disturbances. Then it is checked
//! against the protocols that are proved to lose nothing.

mod alerts;
mod commits;
mod event_files;
mod investigations;
mod logs;
mod on_the_way;
mod payments;
mod questions;
mod raw_files;
mod recorded;
mod repairs;
mod seen_cases;
mod signals;

use crate::searching::SearchJournal;

use std::collections::BTreeSet;

use siem_contracts::table_parts::PerPart;

use alerts::AlertJournal;
use commits::CommitJournal;
pub use commits::part_of;
use event_files::EventFileJournal;
use investigations::InvestigationJournal;
use logs::LogJournal;
use on_the_way::OnTheWayJournal;
use raw_files::RawFileJournal;
use repairs::RepairJournal;
use seen_cases::SeenCaseJournal;
use signals::SignalJournal;

pub use investigations::InvestigationStep;
pub use payments::PaymentJournal;
pub use questions::AskedQuestion;
use questions::QuestionJournal;
pub use raw_files::RawFile;
pub use recorded::{Recorded, RecordedHandler, RecordedQueue};
pub use seen_cases::SeenCase;

#[derive(Default)]
pub struct Journal {
    /// Each part is a table with snapshots of its own.
    pub commits: PerPart<CommitJournal>,
    pub logs: LogJournal,
    pub on_the_way: OnTheWayJournal,
    pub raw_files: RawFileJournal,
    pub event_files: EventFileJournal,
    pub signals: SignalJournal,
    pub payments: PaymentJournal,
    pub alerts: AlertJournal,
    pub questions: QuestionJournal,
    pub investigations: InvestigationJournal,
    pub seen_cases: SeenCaseJournal,
    pub repairs: RepairJournal,
    pub searches: SearchJournal,
}

/// Notes what a message means for a protocol.
pub type Note = fn(&Journal, message: &str);

impl Journal {
    pub async fn check(&self) {
        self.logs.check().await;
        self.on_the_way.check();
        let mut in_other_parts = BTreeSet::new();
        for (part, commits) in self.commits.iter() {
            for raw_object_id in commits.check().await {
                let is_new = in_other_parts.insert(raw_object_id.clone());
                assert!(is_new, "{raw_object_id:?} is also in {part:?}");
            }
        }
        assert!(!in_other_parts.is_empty());
    }
}
