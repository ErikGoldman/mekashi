//! Whether anybody was called silent although one of their logs was on its way.

use std::collections::BTreeMap;
use std::sync::Mutex;

use detect::Silence;
use siem_contracts::interfaces::KvKey;
use siem_contracts::progress::{Reached, Step};
use siem_contracts::table_parts::PartNumber;
use siem_contracts::{Envelope, SourceId, Timestamp, kv_keys};

use crate::MINUTE_MS;

/// Everything is about logs of syslog, which are all from one machine.
#[derive(Default)]
pub struct OnTheWayJournal(Mutex<State>);

#[derive(Default)]
struct State {
    /// By record ID.
    logs: BTreeMap<String, Log>,
    notes: Vec<Noted>,
    /// How often processes worked together until now.
    round: u32,
    wrongly_silent: Vec<String>,
}

#[derive(Debug)]
struct Log {
    received_at: Timestamp,
    /// The part of the raw file that was announced first, and in which round.
    bundled: Option<(PartNumber, u32)>,
}

struct Noted {
    step: Step,
    received_at: Timestamp,
    round: u32,
}

impl OnTheWayJournal {
    pub fn next_round(&self) {
        self.0.lock().unwrap().round += 1;
    }

    pub fn sent(&self, envelope: &str) {
        let envelope: Envelope = serde_json::from_str(envelope).unwrap();
        if envelope.source_id == syslog() {
            let log = Log {
                received_at: envelope.received_at,
                bundled: None,
            };
            let mut state = self.0.lock().unwrap();
            state
                .logs
                .entry(envelope.record_id.to_string())
                .or_insert(log);
        }
    }

    pub fn announced(&self, record_ids: &[String], part: PartNumber) {
        let mut state = self.0.lock().unwrap();
        let round = state.round;
        for record_id in record_ids {
            if let Some(log) = state.logs.get_mut(record_id) {
                log.bundled.get_or_insert((part, round));
            }
        }
    }

    /// Any value that reached the KV store.
    pub fn written(&self, key: &KvKey, value: &str) {
        let mut state = self.0.lock().unwrap();
        let round = state.round;
        if let Some(step) = steps().find(|step| kv_keys::progress(&syslog(), *step) == *key) {
            let Reached { received_at, .. } = serde_json::from_str(value).unwrap();
            state.notes.push(Noted {
                step,
                received_at,
                round,
            });
        } else if key.partition == "silence"
            && let Some(silence) = serde_json::from_str::<Option<Silence>>(value).unwrap()
            && !silence.is_told
        {
            let is_whole_source = key.sort == kv_keys::expected_sender(&syslog(), None).sort;
            let overlooked = state.overlooked(&silence, is_whole_source);
            state.wrongly_silent.extend(overlooked);
        }
    }

    pub fn check(&self) {
        let state = self.0.lock().unwrap();
        assert!(!state.notes.is_empty());
        assert_eq!(state.wrongly_silent, [] as [String; 0]);
    }
}

impl State {
    /// A log that the check had to know of. It could not know it if nobody noted that the log is there, or if later logs
    /// overtook it. What happened in the same round can be later than the check.
    fn overlooked(&self, silence: &Silence, is_whole_source: bool) -> Option<String> {
        let window = &silence.window;
        let mut logs = self.logs.iter();
        let found = logs.find(|(_, log)| {
            let is_in_window = log.received_at >= window.start && log.received_at < window.end;
            let is_ignored =
                self.waits_for_batcher(log) || (!is_whole_source && self.waits_for_detector(log));
            is_in_window && is_ignored
        });
        found.map(|log| format!("{log:?} was on its way, and still {silence:?}"))
    }

    fn waits_for_batcher(&self, log: &Log) -> bool {
        let mut parts = PartNumber::all();
        self.was_noted_before(Step::Received, log)
            && !parts.any(|part| self.is_noted(Step::Bundled(part), log))
    }

    fn waits_for_detector(&self, log: &Log) -> bool {
        log.bundled.is_some_and(|(part, round)| {
            round < self.round
                && self.was_noted_before(Step::Bundled(part), log)
                && !self.is_noted(Step::Detected(part), log)
        })
    }

    fn was_noted_before(&self, step: Step, log: &Log) -> bool {
        let mut notes = self.notes_from(step, log);
        notes.any(|note| note.round < self.round)
    }

    fn is_noted(&self, step: Step, log: &Log) -> bool {
        self.notes_from(step, log).next().is_some()
    }

    /// Those of this log and of later ones.
    fn notes_from(&self, step: Step, log: &Log) -> impl Iterator<Item = &Noted> {
        let from = minute(&log.received_at);
        let notes = self.notes.iter();
        notes.filter(move |note| note.step == step && minute(&note.received_at) >= from)
    }
}

fn steps() -> impl Iterator<Item = Step> {
    let of_parts = PartNumber::all().flat_map(|part| [Step::Bundled(part), Step::Detected(part)]);
    of_parts.chain([Step::Received])
}

/// Each step notes only the first log of a minute.
fn minute(time: &Timestamp) -> i64 {
    (time.unix_ms().unwrap() + MINUTE_MS - 1) / MINUTE_MS
}

fn syslog() -> SourceId {
    "syslog".parse().unwrap()
}
