//! Where shared records live in the KV store, so that every stage finds what Console wrote.

use crate::SourceId;
use crate::interfaces::KvKey;

/// Holds a [`Source`](crate::Source) as JSON.
pub fn source(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: "source".into(),
        sort: source_id.to_string(),
    }
}
