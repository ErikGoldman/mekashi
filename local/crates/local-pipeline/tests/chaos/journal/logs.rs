//! What happened to each log between its sender and the parsers. V21 checks it.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Mutex;

use siem_contracts::decisions::IngestStepKind::{self, *};
use siem_contracts::decisions::{DecisionProgram, IngestStep, IngestTraceFacts, TraceVerdict};
use siem_contracts::testing::UnverifiedIngestTrace;
use siem_contracts::{BlobPath, Envelope, EnvelopeBody, RawObjectRef};

#[derive(Default)]
pub struct LogJournal {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// By record ID.
    histories: BTreeMap<String, History>,
    /// The records in each raw file.
    files: HashMap<BlobPath, BTreeSet<String>>,
}

#[derive(Default)]
struct History {
    /// The raw files and the waiting bodies of the log. A step names one by its position.
    places: Vec<BlobPath>,
    steps: Vec<IngestStep>,
}

impl LogJournal {
    pub fn body(&self, kind: IngestStepKind, path: &BlobPath) {
        let name = path.rsplit('/').next().unwrap();
        let record_id = name.strip_suffix(".zst").unwrap();
        self.state
            .lock()
            .unwrap()
            .write(record_id, kind, Some(path));
    }

    pub fn sent(&self, envelope: &str) {
        let envelope: Envelope = serde_json::from_str(envelope).unwrap();
        let (kind, path) = match &envelope.body {
            EnvelopeBody::Inline { .. } => (SentWhole, None),
            EnvelopeBody::Stored { path, .. } => (SentWithBody, Some(path)),
        };
        let mut state = self.state.lock().unwrap();
        state.write(&envelope.record_id, kind, path);
    }

    pub fn acknowledged(&self, record_id: &str) {
        self.state
            .lock()
            .unwrap()
            .write(record_id, Acknowledged, None);
    }

    pub fn file_saved(&self, path: &BlobPath, record_ids: Vec<String>) {
        let mut state = self.state.lock().unwrap();
        state
            .files
            .insert(path.clone(), record_ids.into_iter().collect());
        state.write_for_all_in(path, FileSaved);
    }

    pub fn status_created(&self, path: &BlobPath) {
        self.state
            .lock()
            .unwrap()
            .write_for_all_in(path, StatusCreated);
    }

    pub fn file_announced(&self, raw_object: &str) {
        let raw_object: RawObjectRef = serde_json::from_str(raw_object).unwrap();
        let mut state = self.state.lock().unwrap();
        state.write_for_all_in(&raw_object.path, FileAnnounced);
    }

    pub fn finished(&self, envelope: &str) {
        let envelope: Envelope = serde_json::from_str(envelope).unwrap();
        self.state
            .lock()
            .unwrap()
            .write(&envelope.record_id, Finished, None);
    }

    /// Panics unless every log went through the protocol, and no message was left.
    pub async fn check(&self) {
        let histories = std::mem::take(&mut self.state.lock().unwrap().histories);
        assert!(!histories.is_empty());
        for (record_id, History { steps, .. }) in histories {
            let was_sent = steps
                .iter()
                .any(|s| matches!(s.kind, SentWhole | SentWithBody));
            let is_finished = steps.iter().any(|step| step.kind == Finished);
            assert_eq!(was_sent, is_finished, "{record_id} {steps:?}");
            let trace = IngestTraceFacts { steps };
            let verdict = UnverifiedIngestTrace.ask(&trace).await.unwrap();
            assert_eq!(verdict, TraceVerdict::Follows, "{record_id} {trace:#?}");
        }
    }
}

impl State {
    fn write(&mut self, record_id: &str, kind: IngestStepKind, place: Option<&BlobPath>) {
        let history = self.histories.entry(record_id.to_owned()).or_default();
        let place = place.map_or(0, |path| history.number(path));
        history.steps.push(IngestStep { kind, place });
    }

    fn write_for_all_in(&mut self, file: &BlobPath, kind: IngestStepKind) {
        let record_ids = self.files.get(file).cloned();
        let record_ids =
            record_ids.unwrap_or_else(|| panic!("{kind:?}, but {file:?} is not there"));
        for record_id in record_ids {
            self.write(&record_id, kind, Some(file));
        }
    }
}

impl History {
    fn number(&mut self, path: &BlobPath) -> u64 {
        let known = self.places.iter().position(|place| place == path);
        let number = known.unwrap_or_else(|| {
            self.places.push(path.clone());
            self.places.len() - 1
        });
        number as u64
    }
}
