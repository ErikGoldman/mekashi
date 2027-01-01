use std::collections::BTreeSet;
use std::sync::Mutex;

use siem_contracts::{BlobPath, TableName};
use storage::testing::MemoryTables;

/// The files of events that merges replaced and that somebody deleted since.
#[derive(Default)]
pub struct EventFileJournal(Mutex<BTreeSet<BlobPath>>);

impl EventFileJournal {
    pub fn deleted(&self, path: &BlobPath) {
        self.0.lock().unwrap().insert(path.clone());
    }

    pub fn deleted_count(&self) -> usize {
        self.0.lock().unwrap().len()
    }

    /// V49. That the detector read each of them shows in the signals.
    pub fn check(&self, tables: &MemoryTables) {
        let deleted = self.0.lock().unwrap();
        for file in tables.files(TableName::Events) {
            let is_deleted = deleted.contains(&file.path);
            assert!(!is_deleted, "the table has no file {:?}", file.path);
        }
    }
}
