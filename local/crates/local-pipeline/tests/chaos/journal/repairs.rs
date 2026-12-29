use std::sync::Mutex;

/// When a question about a parser reached a model, the oldest first. Each may have been paid.
#[derive(Default)]
pub struct RepairJournal(Mutex<Vec<i64>>);

impl RepairJournal {
    pub fn asked(&self, at_unix_ms: i64) {
        self.0.lock().unwrap().push(at_unix_ms);
    }

    pub fn all(&self) -> Vec<i64> {
        self.0.lock().unwrap().clone()
    }
}
