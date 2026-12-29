use crate::decisions::RecordState;
use crate::{RawObjectRef, RawObjectStatus, RecordStates, SchemaVersion, Timestamp};

const LETTERS: [(char, RecordState); 3] = [
    ('w', RecordState::Pending),
    ('p', RecordState::Parsed),
    ('d', RecordState::Discarded),
];

impl RawObjectStatus {
    /// The status of an object that no parser has seen.
    pub fn all_waiting(raw_object: RawObjectRef, newest_received_at: Timestamp) -> Self {
        let record_count = usize::try_from(raw_object.record_count).expect("records fit in memory");
        Self {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            record_states: vec![RecordState::Pending; record_count]
                .into_iter()
                .collect(),
            raw_object,
            newest_received_at,
            promotion_seq: 0,
            deletion_started: false,
        }
    }
}

impl RecordStates {
    pub fn states(&self) -> Vec<RecordState> {
        let state = |letter| LETTERS.into_iter().find(|(known, _)| *known == letter);
        let states = self.chars().map(state);
        states.map(|it| it.expect("only known letters").1).collect()
    }
}

impl FromIterator<RecordState> for RecordStates {
    fn from_iter<T: IntoIterator<Item = RecordState>>(states: T) -> Self {
        let letter = |state| LETTERS.into_iter().find(|(_, known)| *known == state);
        let letters = states.into_iter().map(letter);
        let letters: String = letters
            .map(|it| it.expect("each state has a letter").0)
            .collect();
        letters.parse().expect("only known letters")
    }
}
