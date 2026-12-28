//! Where shared records live in the KV store, so that every stage finds what another wrote.

use crate::interfaces::KvKey;
use crate::{BlobPath, SourceId, SourceScope};

/// Holds every [`Source`](crate::Source), each as JSON under its ID.
pub const SOURCES: &str = "source";

pub fn source(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: SOURCES.into(),
        sort: source_id.to_string(),
    }
}

/// Holds a [`RawTtlSetting`](crate::RawTtlSetting) as JSON.
pub fn raw_ttl(scope: &SourceScope) -> KvKey {
    scoped("raw_ttl", scope)
}

/// Holds a [`GroupFieldsSetting`](crate::GroupFieldsSetting) as JSON.
pub fn group_fields(scope: &SourceScope) -> KvKey {
    scoped("group_fields", scope)
}

fn scoped(setting: &str, scope: &SourceScope) -> KvKey {
    KvKey {
        partition: setting.into(),
        sort: match scope {
            SourceScope::Global => "global".into(),
            SourceScope::Source(source_id) => format!("source/{}", source_id.as_str()),
        },
    }
}

/// Holds the [`ActiveParser`](crate::ActiveParser) of a source as JSON.
pub fn active_parser(source_id: &SourceId) -> KvKey {
    KvKey {
        partition: "active_parser".into(),
        sort: source_id.to_string(),
    }
}

/// Holds a [`RawObjectStatus`](crate::RawObjectStatus) as JSON. `path` is that of the raw object.
pub fn raw_object_status(source_id: &SourceId, path: &BlobPath) -> KvKey {
    KvKey {
        partition: raw_object_statuses(source_id),
        sort: path.to_string(),
    }
}

/// The partition with the status of every raw object of a source, from the oldest day to the newest.
pub fn raw_object_statuses(source_id: &SourceId) -> String {
    format!("raw_object_status/{}", source_id.as_str())
}
