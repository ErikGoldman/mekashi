use std::sync::Mutex;

/// What a model was asked about a group.
#[derive(Clone, Debug)]
pub struct AskedQuestion {
    pub entity: String,
    /// The day of the group.
    pub window_start: String,
    pub signal_count: usize,
    pub at_unix_ms: i64,
}

/// Every question that reached a model, the oldest first. Each may have been paid.
#[derive(Default)]
pub struct QuestionJournal(Mutex<Vec<AskedQuestion>>);

impl QuestionJournal {
    pub fn asked(&self, question: AskedQuestion) {
        self.0.lock().unwrap().push(question);
    }

    pub fn all(&self) -> Vec<AskedQuestion> {
        self.0.lock().unwrap().clone()
    }
}
