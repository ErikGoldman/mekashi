use std::collections::BTreeMap;
use std::sync::Mutex;

use siem_contracts::{Alert, AlertKind};

/// Every alert that a stage sent to people.
#[derive(Default)]
pub struct AlertJournal(Mutex<BTreeMap<String, Alert>>);

impl AlertJournal {
    pub fn sent(&self, message: &str) {
        let alert: Alert = serde_json::from_str(message).unwrap();
        let alert_id = alert.alert_id.to_string();
        self.0.lock().unwrap().insert(alert_id, alert);
    }

    pub fn ids(&self) -> Vec<String> {
        self.0.lock().unwrap().keys().cloned().collect()
    }

    /// Each once, by its ID.
    pub fn of(&self, kind: AlertKind) -> BTreeMap<String, Alert> {
        let alerts = self.0.lock().unwrap();
        let own = alerts.iter().filter(|(_, alert)| alert.kind == kind);
        own.map(|(id, alert)| (id.clone(), alert.clone())).collect()
    }
}
