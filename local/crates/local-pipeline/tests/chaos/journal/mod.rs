//! Writes down what really happened between processes, below all disturbances. Then it is checked
//! against the protocols that are proved to lose nothing.

mod commits;
mod logs;
mod recorded;

use commits::CommitJournal;
use logs::LogJournal;

pub use recorded::{Recorded, RecordedHandler, RecordedQueue};

#[derive(Default)]
pub struct Journal {
    pub commits: CommitJournal,
    pub logs: LogJournal,
}

/// Notes what a message means for a protocol.
pub type Note = fn(&Journal, message: &str);

impl Journal {
    pub async fn check(&self) {
        self.logs.check().await;
        self.commits.check().await;
    }
}
