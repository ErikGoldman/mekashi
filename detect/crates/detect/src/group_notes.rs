use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Kv, KvKey, MAX_KV_VALUE_BYTES};
use siem_contracts::{ErrorKind, InterfaceError, Timestamp};

use crate::seen_event::{SeenEvent, newest_of_each};

const NOTES_PER_PAGE: usize = 1_000;
const NOTE: &str = "events/";

/// The events of each group, as the detectors wrote them down. So nobody has to look for them in the big table, and it
/// does not matter how many other events there are.
///
/// Every batch writes its own notes, so detectors never wait for each other.
pub(crate) struct GroupNotes<'a>(pub &'a dyn Kv);

impl GroupNotes<'_> {
    /// Once more changes nothing.
    pub async fn write(
        &self,
        group: &str,
        events: &[SeenEvent],
        keep_until: &Timestamp,
    ) -> Result<(), InterfaceError> {
        for note in notes_about(events) {
            let key = KvKey {
                partition: group.to_owned(),
                sort: format!("{NOTE}{}", sha256(note.as_bytes()).as_str()),
            };
            match self.0.put_if_absent(&key, &note, Some(keep_until)).await {
                Err(error) if error.kind != ErrorKind::Conflict => return Err(error),
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn read(&self, group: &str) -> Result<Vec<SeenEvent>, InterfaceError> {
        let mut events = Vec::new();
        let mut next_page: Option<String> = None;
        loop {
            let page = next_page.as_deref();
            let page = self.0.query(group, NOTE, page, NOTES_PER_PAGE).await?;
            for note in &page.records {
                events.extend(read_note(&note.value)?);
            }
            next_page = page.next_page;
            if next_page.is_none() {
                return Ok(newest_of_each(events));
            }
        }
    }
}

/// As few as possible. Each is a JSON array that fits into one record.
fn notes_about(events: &[SeenEvent]) -> Vec<String> {
    let mut notes: Vec<String> = Vec::new();
    for event in events {
        let event = in_one_record(event);
        match notes.last_mut() {
            Some(note) if note.len() + event.len() + "[,]".len() <= MAX_KV_VALUE_BYTES => {
                note.push(',');
                note.push_str(&event);
            }
            _ => notes.push(event),
        }
    }
    notes.iter().map(|events| format!("[{events}]")).collect()
}

/// An event that names far too much counts all the same, but a signal then does not say what it is about.
fn in_one_record(event: &SeenEvent) -> String {
    let to_json = |event: &SeenEvent| serde_json::to_string(event).expect("it is valid JSON");
    let whole = to_json(event);
    if whole.len() + "[]".len() <= MAX_KV_VALUE_BYTES {
        return whole;
    }
    tracing::warn!(
        event_id = event.event_id.as_str(),
        "an event names too much to note it"
    );
    to_json(&SeenEvent {
        entities: Vec::new(),
        ..event.clone()
    })
}

fn read_note(note: &str) -> Result<Vec<SeenEvent>, InterfaceError> {
    serde_json::from_str(note).map_err(|error| {
        let message = format!("not a note about a group: {error}");
        InterfaceError::new(ErrorKind::Permanent, message)
    })
}
