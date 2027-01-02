use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use siem_contracts::{BlobPath, EnvelopeHeader, RawObjectRef};

/// Every raw file that there ever was, because the sweeper deletes some during a run.
#[derive(Default)]
pub struct RawFileJournal(Mutex<State>);

#[derive(Default)]
struct State {
    /// A record can be in a file twice.
    headers: BTreeMap<BlobPath, Vec<EnvelopeHeader>>,
    files: BTreeMap<BlobPath, RawFile>,
    /// Also those that came back.
    ever_deleted: BTreeSet<BlobPath>,
    given_up: BTreeSet<(BlobPath, usize)>,
}

#[derive(Clone)]
pub struct RawFile {
    pub reference: RawObjectRef,
    /// Of its records, in their order.
    pub headers: Vec<EnvelopeHeader>,
    /// If Ingest stops before that, the logs are in another file too.
    pub is_announced: bool,
    pub is_deleted: bool,
}

impl RawFile {
    pub fn record_ids(&self) -> Vec<String> {
        record_ids(&self.headers)
    }
}

pub fn record_ids(headers: &[EnvelopeHeader]) -> Vec<String> {
    let record_ids = headers.iter().map(|header| header.record_id.to_string());
    record_ids.collect()
}

impl RawFileJournal {
    /// A message that comes back after the deletion brings the file back, until the next sweep.
    pub fn saved(&self, path: &BlobPath, headers: Vec<EnvelopeHeader>) {
        let mut state = self.0.lock().unwrap();
        if let Some(file) = state.files.get_mut(path) {
            file.is_deleted = false;
        }
        state.headers.insert(path.clone(), headers);
    }

    pub fn noted(&self, reference: RawObjectRef) {
        let mut state = self.0.lock().unwrap();
        let file = RawFile {
            headers: state.headers[&reference.path].clone(),
            is_announced: false,
            is_deleted: false,
            reference,
        };
        state.files.insert(file.reference.path.clone(), file);
    }

    pub fn announced(&self, raw_object: &str) -> RawFile {
        let reference: RawObjectRef = serde_json::from_str(raw_object).unwrap();
        let mut state = self.0.lock().unwrap();
        let file = state.files.get_mut(&reference.path);
        let file = file.expect("only files with a status are announced");
        file.is_announced = true;
        file.clone()
    }

    pub fn deleted(&self, path: &BlobPath) {
        let mut state = self.0.lock().unwrap();
        state.ever_deleted.insert(path.clone());
        let file = state.files.get_mut(path);
        file.expect("only files with a status are deleted")
            .is_deleted = true;
    }

    pub fn was_ever_deleted(&self, path: &BlobPath) -> bool {
        self.0.lock().unwrap().ever_deleted.contains(path)
    }

    /// A person asked for it, and it may have failed.
    pub fn asked_to_give_up(&self, path: &BlobPath, record_index: usize) {
        let mut state = self.0.lock().unwrap();
        state.given_up.insert((path.clone(), record_index));
    }

    pub fn may_be_given_up(&self, path: &BlobPath, record_index: usize) -> bool {
        let state = self.0.lock().unwrap();
        state.given_up.contains(&(path.clone(), record_index))
    }

    /// The records that somebody may have given up in one of their files.
    pub fn given_up(&self) -> BTreeSet<String> {
        let state = self.0.lock().unwrap();
        let given_up = state.given_up.iter();
        given_up
            .map(|(path, index)| state.headers[path][*index].record_id.to_string())
            .collect()
    }

    pub fn all(&self) -> Vec<RawFile> {
        self.0.lock().unwrap().files.values().cloned().collect()
    }
}
