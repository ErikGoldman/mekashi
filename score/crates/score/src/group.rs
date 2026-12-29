use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{CaseState, SeverityCounts};
use siem_contracts::identity::sha256;
use siem_contracts::{EntityType, Id, NonEmptyText, Severity, Sha256, SourceId, Timestamp};

use crate::case::CaseNumber;

/// All signals with the same entity in the same window of event time.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct GroupId {
    pub entity_type: EntityType,
    pub entity_value: NonEmptyText,
    pub window_start: Timestamp,
}

impl GroupId {
    /// An entity value can be longer than a key may be, so keys have this.
    pub fn digest(&self) -> Sha256 {
        let (entity_type, start) = (self.entity_type.as_str(), self.window_start.as_str());
        sha256(format!("{entity_type}\n{start}\n{}", self.entity_value.as_str()).as_bytes())
    }
}

/// What Scoring notes about a signal when it comes for the first time. It never changes, even if the settings do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct KnownSignal {
    pub groups: Vec<GroupId>,
    pub rule_id: Id,
    pub source_id: SourceId,
    pub severity: Severity,
    pub event_time: Timestamp,
    pub event_count: usize,
}

/// How many signal IDs a group remembers.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Limits {
    pub severe: usize,
    /// At least 1. The newest signal must be there until it is listed as a member.
    pub recent: usize,
}

/// What Scoring keeps about a group. All signals are in the table `signal_entities`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveGroup {
    pub counts: SeverityCounts,
    /// The most severe signals, with the most severe first.
    pub severe: Vec<SevereSignal>,
    /// The signals that came last, with the newest first.
    pub recent: Vec<Sha256>,
    pub case: Option<LiveCase>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct SevereSignal {
    pub signal_id: Sha256,
    pub severity: Severity,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LiveCase {
    pub number: CaseNumber,
    /// All members of the group are in the case.
    pub is_settled: bool,
}

impl LiveGroup {
    pub fn remembers(&self, signal_id: &Sha256) -> bool {
        self.recent.contains(signal_id)
            || self
                .severe
                .iter()
                .any(|severe| severe.signal_id == *signal_id)
    }

    /// Every signal that it remembers, each once.
    pub fn signal_ids(&self) -> Vec<Sha256> {
        let severe = self.severe.iter().map(|severe| &severe.signal_id);
        let mut signal_ids: Vec<Sha256> = severe.cloned().collect();
        for signal_id in &self.recent {
            if !signal_ids.contains(signal_id) {
                signal_ids.push(signal_id.clone());
            }
        }
        signal_ids
    }

    /// The signals that one of the lists drops when one more is added.
    pub fn dropped_by_next(&self, limits: Limits) -> Vec<Sha256> {
        let severe = self.severe.iter().skip(limits.severe.saturating_sub(1));
        let recent = self.recent.iter().skip(limits.recent.saturating_sub(1));
        severe
            .map(|severe| &severe.signal_id)
            .chain(recent)
            .cloned()
            .collect()
    }

    pub fn add(&mut self, signal: SevereSignal, place: usize, limits: Limits) {
        self.recent.insert(0, signal.signal_id.clone());
        self.recent.truncate(limits.recent);
        self.severe.insert(place.min(self.severe.len()), signal);
        self.severe.truncate(limits.severe);
    }

    pub fn case_state(&self) -> CaseState {
        match self.case {
            None => CaseState::None,
            Some(case) if case.is_settled => CaseState::Settled,
            Some(_) => CaseState::Open,
        }
    }
}

pub(crate) fn severity_number(severity: Severity) -> u8 {
    match severity {
        Severity::Informational => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}
