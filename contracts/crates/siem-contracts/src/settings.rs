use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::interfaces::{Kv, KvKey, KvRecord};
use crate::{
    EntityType, ErrorKind, EventTimesSetting, InterfaceError, Result, SchemaVersion, SourceId,
    SourceScope, Timestamp, UnlikelyTime, kv_keys,
};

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

/// The setting of a source among all of them, or else the global one.
pub fn own_or_global<'a, T>(
    settings: &'a [T],
    scope: impl Fn(&T) -> &SourceScope,
    own: &SourceScope,
) -> Option<&'a T> {
    let of = |wanted: &SourceScope| settings.iter().find(|setting| scope(setting) == wanted);
    of(own).or_else(|| of(&SourceScope::Global))
}

/// Counts as long as nobody has set anything about times.
pub fn default_event_times() -> EventTimesSetting {
    /// A sender that was offline for some days can send what it has kept.
    const MAX_HOURS_LATE: u64 = 7 * 24;
    /// Clocks differ a little.
    const MAX_MINUTES_AHEAD: u64 = 10;
    const CURRENT_WITHIN_MINUTES: u64 = 60;
    EventTimesSetting {
        schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
        scope: SourceScope::Global,
        max_hours_late: MAX_HOURS_LATE.try_into().expect("it is allowed"),
        max_minutes_ahead: MAX_MINUTES_AHEAD.try_into().expect("it is allowed"),
        otherwise: UnlikelyTime::Fail,
        current_within_minutes: CURRENT_WITHIN_MINUTES.try_into().expect("it is allowed"),
    }
}

const PAGE: usize = 100;

/// Reads a record that is stored as JSON. A record that is damaged is a permanent error.
pub async fn find_record<T: DeserializeOwned>(kv: &dyn Kv, key: &KvKey) -> Result<Option<T>> {
    let found = find_with_version(kv, key).await?;
    Ok(found.map(|(record, _)| record))
}

/// Like [`find_record`], with the version that a compare-and-set needs.
pub async fn find_with_version<T: DeserializeOwned>(
    kv: &dyn Kv,
    key: &KvKey,
) -> Result<Option<(T, String)>> {
    match kv.get(key).await {
        Err(error) if error.kind == ErrorKind::NotFound => Ok(None),
        found => {
            let record = found?;
            Ok(Some((read_record(&record)?, record.version)))
        }
    }
}

/// Reads a whole partition. One record that is damaged is an error, so that nobody misses it.
pub async fn all_records<T: DeserializeOwned>(kv: &dyn Kv, partition: &str) -> Result<Vec<T>> {
    records_with_prefix(kv, partition, "").await
}

/// Like [`all_records`], for those whose `sort` starts with the prefix.
pub async fn records_with_prefix<T: DeserializeOwned>(
    kv: &dyn Kv,
    partition: &str,
    prefix: &str,
) -> Result<Vec<T>> {
    let mut all = Vec::new();
    let mut page = None;
    loop {
        let found = kv.query(partition, prefix, page.as_deref(), PAGE).await?;
        for record in &found.records {
            all.push(read_record(record)?);
        }
        page = found.next_page;
        if page.is_none() {
            return Ok(all);
        }
    }
}

/// Whether a person marked the entity as common.
pub async fn is_common(kv: &dyn Kv, entity_type: &EntityType, value: &str) -> Result<bool> {
    match kv.get(&kv_keys::common_entity(entity_type, value)).await {
        Ok(_) => Ok(true),
        Err(error) if error.kind == ErrorKind::NotFound => Ok(false),
        Err(error) => Err(error),
    }
}

/// Creates or replaces a record. A person changes a setting with a [`SettingEditor`](crate::SettingEditor), which
/// also notes the change. Fails with a conflict if somebody else saves it at
/// the same moment.
pub async fn save_record(kv: &dyn Kv, key: &KvKey, record: &impl Serialize) -> Result<()> {
    let value = serde_json::to_string(record).expect("contract records are valid JSON");
    match kv.get(key).await {
        Ok(old) => kv.compare_and_set(key, &old.version, &value, None).await?,
        Err(error) if error.kind == ErrorKind::NotFound => {
            kv.put_if_absent(key, &value, None).await?
        }
        Err(error) => return Err(error),
    };
    Ok(())
}

/// The interface has no delete, but a record is gone once it expires. Returns the new version.
pub async fn expire_record(kv: &dyn Kv, record: &KvRecord, now: &Timestamp) -> Result<String> {
    kv.compare_and_set(&record.key, &record.version, &record.value, Some(now))
        .await
}

/// Reads the JSON in a record. If it is damaged, that is a permanent error.
pub fn read_record<T: DeserializeOwned>(record: &KvRecord) -> Result<T> {
    serde_json::from_str(&record.value).map_err(|error| {
        let KvKey { partition, sort } = &record.key;
        let message = format!("{partition}/{sort} is damaged: {error}");
        InterfaceError::new(ErrorKind::Permanent, message)
    })
}
