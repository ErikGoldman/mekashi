use serde::de::DeserializeOwned;

use crate::interfaces::{Kv, KvKey};
use crate::{ErrorKind, InterfaceError, Result, SourceId, SourceScope};

/// Reads the setting of a source, or the global one if the source has none of its own.
///
/// `key` is a function of [`kv_keys`](crate::kv_keys). A damaged setting is an error, and never
/// falls back to the global one.
pub async fn setting_for_source<T: DeserializeOwned>(
    kv: &dyn Kv,
    key: fn(&SourceScope) -> KvKey,
    source_id: &SourceId,
) -> Result<Option<T>> {
    for scope in [SourceScope::Source(source_id.clone()), SourceScope::Global] {
        if let Some(setting) = find_record(kv, &key(&scope)).await? {
            return Ok(Some(setting));
        }
    }
    Ok(None)
}

/// Reads a record that is stored as JSON. A record that is damaged is a permanent error.
pub async fn find_record<T: DeserializeOwned>(kv: &dyn Kv, key: &KvKey) -> Result<Option<T>> {
    let record = match kv.get(key).await {
        Err(error) if error.kind == ErrorKind::NotFound => return Ok(None),
        found => found?,
    };
    serde_json::from_str(&record.value)
        .map(Some)
        .map_err(|error| {
            let message = format!("{}/{} is damaged: {error}", key.partition, key.sort);
            InterfaceError::new(ErrorKind::Permanent, message)
        })
}
