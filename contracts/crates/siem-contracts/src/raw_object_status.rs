use crate::decisions::RecordState;
use crate::{RawObjectRef, RawObjectStatus, SchemaVersion, Timestamp};

const WAITING: char = 'w';
const PARSED: char = 'p';
const DISCARDED: char = 'd';

impl RawObjectStatus {
    /// The status of an object that no parser has seen.
    pub fn all_waiting(raw_object: RawObjectRef, newest_received_at: Timestamp) -> Self {
        let record_count = usize::try_from(raw_object.record_count).expect("records fit in memory");
        let record_states = WAITING.to_string().repeat(record_count);
        Self {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            raw_object,
            newest_received_at,
            record_states: record_states.parse().expect("only known letters"),
            deletion_started: false,
        }
    }

    pub fn states(&self) -> Vec<RecordState> {
        self.record_states
            .chars()
            .map(|letter| match letter {
                PARSED => RecordState::Parsed,
                DISCARDED => RecordState::Discarded,
                _ => RecordState::Pending,
            })
            .collect()
    }
}
