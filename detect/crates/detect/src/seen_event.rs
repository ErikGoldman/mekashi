use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use siem_contracts::decisions::EventRole;
use siem_contracts::{Entity, Event, Sha256, Timestamp, TraceId};

/// What a rule needs of an event once it knows its role: enough to find a match and to name it in a signal.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct SeenEvent {
    pub role: EventRole,
    pub event_id: Sha256,
    pub event_time: Timestamp,
    /// Of the parser that made it.
    pub promotion_seq: u64,
    pub trace_id: TraceId,
    pub entities: Vec<Entity>,
}

impl SeenEvent {
    pub fn new(role: EventRole, event: &Event) -> Self {
        Self {
            role,
            event_id: event.event_id.clone(),
            event_time: event.event_time.clone(),
            promotion_seq: event.promotion_seq,
            trace_id: event.trace_id.clone(),
            entities: event.entities.clone(),
        }
    }
}

/// Something that is known of an event.
pub(crate) trait EventVersion {
    /// Which event it is, and the `promotion_seq` of the parser that made it.
    fn version(&self) -> (&Sha256, u64);
}

impl EventVersion for SeenEvent {
    fn version(&self) -> (&Sha256, u64) {
        (&self.event_id, self.promotion_seq)
    }
}

impl EventVersion for &Event {
    fn version(&self) -> (&Sha256, u64) {
        (&self.event_id, self.promotion_seq)
    }
}

/// Several raw objects can have the same event, and several parsers can have read it. Keeps what the newest one made.
pub(crate) fn newest_of_each<T: EventVersion>(events: impl IntoIterator<Item = T>) -> Vec<T> {
    let mut newest: HashMap<Sha256, T> = HashMap::new();
    for event in events {
        let (event_id, promotion_seq) = event.version();
        let known = newest.get(event_id);
        if known.is_none_or(|known| known.version().1 < promotion_seq) {
            newest.insert(event_id.clone(), event);
        }
    }
    newest.into_values().collect()
}
