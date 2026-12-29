use std::collections::BTreeSet;
use std::sync::Mutex;

use siem_contracts::{Id, Sha256};

/// What a person saw who then gave a verdict.
#[derive(Clone, Debug)]
pub struct SeenCase {
    pub case_id: Id,
    pub signal_ids: BTreeSet<Sha256>,
}

#[derive(Default)]
pub struct SeenCaseJournal(Mutex<Vec<SeenCase>>);

impl SeenCaseJournal {
    pub fn seen(&self, case: SeenCase) {
        self.0.lock().unwrap().push(case);
    }

    pub fn all(&self) -> Vec<SeenCase> {
        self.0.lock().unwrap().clone()
    }
}
