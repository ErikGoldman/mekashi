use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use siem_contracts::{CaseRequest, Sha256};

/// A question about a case that reached a model.
#[derive(Clone, Debug)]
pub struct InvestigationStep {
    pub case_id: String,
    pub at_unix_ms: i64,
    pub cost_microusd: u64,
}

#[derive(Default)]
pub struct InvestigationJournal {
    /// The signals that Scoring named for each case.
    requested: Mutex<BTreeMap<String, BTreeSet<Sha256>>>,
    steps: Mutex<Vec<InvestigationStep>>,
}

impl InvestigationJournal {
    pub fn requested(&self, message: &str) {
        let request: CaseRequest = serde_json::from_str(message).unwrap();
        let case_id = request.case_id.to_string();
        let mut requested = self.requested.lock().unwrap();
        let signals = requested.entry(case_id).or_default();
        signals.extend(request.signal_ids.iter().cloned());
    }

    pub fn requested_cases(&self) -> BTreeSet<String> {
        self.requested.lock().unwrap().keys().cloned().collect()
    }

    pub fn signals_of(&self, case_id: &str) -> BTreeSet<Sha256> {
        self.requested.lock().unwrap()[case_id].clone()
    }

    pub fn asked(&self, step: InvestigationStep) {
        self.steps.lock().unwrap().push(step);
    }

    /// The oldest first.
    pub fn steps(&self) -> Vec<InvestigationStep> {
        self.steps.lock().unwrap().clone()
    }
}
