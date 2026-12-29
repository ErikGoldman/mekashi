use std::sync::Mutex;

/// The costs of which the queue confirmed that it has them.
#[derive(Default)]
pub struct PaymentJournal(Mutex<Vec<u64>>);

impl PaymentJournal {
    pub fn recorded(&self, cost: u64) {
        self.0.lock().unwrap().push(cost);
    }

    pub fn costs(&self) -> Vec<u64> {
        self.0.lock().unwrap().clone()
    }
}
