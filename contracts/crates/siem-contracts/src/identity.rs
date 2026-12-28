//! Derived identifiers. `contracts/suite/identity.json` holds known answers.
//!
//! Each ID is the SHA-256 of its parts joined by newlines. No part can contain a newline: IDs,
//! numbers and timestamps are restricted by their schemas, and entity values are hashed first.

use sha2::{Digest, Sha256 as Hasher};

use crate::{Entity, Id, Sha256, TimeWindow};

/// Identifies the event at `position` in the parser output of one record.
pub fn event_id(record_id: &Id, position: u64) -> Sha256 {
    digest_of_lines(&["event", record_id, &position.to_string()])
}

/// Identifies a signal by its rule, window and events.
///
/// A signal about missing data has no events. Its entities take their place, because otherwise
/// two machines that go silent in the same window would share an ID and one alert would be lost.
pub fn signal_id(
    rule_id: &Id,
    rule_version: u64,
    window: &TimeWindow,
    event_ids: &[Sha256],
    entities: &[Entity],
) -> Sha256 {
    let mut subjects: Vec<String> = if event_ids.is_empty() {
        entities.iter().map(entity_line).collect()
    } else {
        event_ids.iter().map(|id| id.to_string()).collect()
    };
    subjects.sort_unstable();

    let rule_version = rule_version.to_string();
    let mut lines: Vec<&str> = vec!["signal", rule_id, &rule_version, &window.start, &window.end];
    lines.extend(subjects.iter().map(String::as_str));
    digest_of_lines(&lines)
}

fn entity_line(entity: &Entity) -> String {
    let value_digest = sha256(entity.value.as_bytes());
    format!("{}:{}", *entity.type_, *value_digest)
}

fn digest_of_lines(lines: &[&str]) -> Sha256 {
    sha256(lines.join("\n").as_bytes())
}

/// Digest of raw bytes, as used by `RawObjectRef::sha256`.
pub fn sha256(bytes: &[u8]) -> Sha256 {
    let hex: String = Hasher::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    Sha256::try_from(hex).expect("a SHA-256 digest is 64 hex digits")
}
