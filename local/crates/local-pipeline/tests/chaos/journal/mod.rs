//! Writes down what really happened between processes, below all disturbances. Then it is checked
//! against the protocols that are proved to lose nothing.

mod alerts;
mod commits;
mod investigations;
mod logs;
mod payments;
mod questions;
mod raw_files;
mod recorded;
mod repairs;
mod seen_cases;
mod signals;

use alerts::AlertJournal;
use commits::CommitJournal;
use investigations::InvestigationJournal;
use logs::LogJournal;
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
    pub commits: CommitJournal,
    pub logs: LogJournal,
    pub raw_files: RawFileJournal,
    pub signals: SignalJournal,
    pub payments: PaymentJournal,
    pub alerts: AlertJournal,
    pub questions: QuestionJournal,
    pub investigations: InvestigationJournal,
    pub seen_cases: SeenCaseJournal,
    pub repairs: RepairJournal,
}

/// Notes what a message means for a protocol.
pub type Note = fn(&Journal, message: &str);

impl Journal {
    pub async fn check(&self) {
        self.logs.check().await;
        self.commits.check().await;
    }
}
