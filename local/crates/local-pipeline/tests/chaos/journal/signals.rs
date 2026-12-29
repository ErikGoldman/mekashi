use std::collections::BTreeMap;
use std::sync::Mutex;

use siem_contracts::Signal;

/// Every signal that Detection sent to Scoring.
#[derive(Default)]
pub struct SignalJournal(Mutex<BTreeMap<String, Signal>>);

impl SignalJournal {
    pub fn sent(&self, message: &str) {
        let signal: Signal = serde_json::from_str(message).unwrap();
        let signal_id = signal.signal_id.to_string();
        self.0.lock().unwrap().insert(signal_id, signal);
    }

    /// Each once.
    pub fn all(&self) -> Vec<Signal> {
        self.0.lock().unwrap().values().cloned().collect()
    }
}
