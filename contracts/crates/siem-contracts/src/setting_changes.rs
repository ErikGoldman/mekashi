use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use crate::interfaces::{Clock, Kv, KvKey, KvRecord};
use crate::own_logs::{OwnLog, OwnSource};
use crate::settings::{all_records, expire_record, read_record};
use crate::{
    ErrorKind, NonEmptyText, Result, SchemaVersion, SettingChange, SettingName, TraceId, kv_keys,
};

/// Changes settings for one person, and notes each change as a [`SettingChange`] and as an [`OwnLog`].
///
/// The notes are written first, so that no change goes unnoticed. They are taken back if somebody else changed the setting
/// at the same moment. If the program stops between the two, or the database does not say whether it saved the setting,
/// they can remain of a change that did not happen.
pub struct SettingEditor<'a> {
    pub kv: &'a dyn Kv,
    pub clock: &'a dyn Clock,
    pub user: NonEmptyText,
    pub trace_id: TraceId,
}

impl SettingEditor<'_> {
    /// Creates or replaces the setting. Fails with a conflict if somebody else changes it at the same moment.
    pub async fn save(
        &self,
        name: SettingName,
        key: &KvKey,
        setting: &impl Serialize,
    ) -> Result<()> {
        let old = self.current(key).await?;
        self.replace(name, key, old.as_ref(), fields(setting)).await
    }

    /// Like [`save`](Self::save), for a new value that depends on the old one. Nobody else's change gets lost, because
    /// `change` sees exactly the value that is replaced. If `change` fails, nothing happens.
    pub async fn change<T: Serialize + DeserializeOwned>(
        &self,
        name: SettingName,
        key: &KvKey,
        change: impl FnOnce(Option<T>) -> Result<T>,
    ) -> Result<T> {
        let old = self.current(key).await?;
        let new = change(old.as_ref().map(read_record).transpose()?)?;
        self.replace(name, key, old.as_ref(), fields(&new)).await?;
        Ok(new)
    }

    async fn replace(
        &self,
        name: SettingName,
        key: &KvKey,
        old: Option<&KvRecord>,
        new: Map<String, Value>,
    ) -> Result<()> {
        let notes = self.note(name, key, old, new.clone()).await?;
        let value = Value::Object(new).to_string();
        let saved = match old {
            Some(old) => {
                self.kv
                    .compare_and_set(key, &old.version, &value, None)
                    .await
            }
            None => self.kv.put_if_absent(key, &value, None).await,
        };
        self.keep_or_take_back(notes, saved).await
    }

    /// Does nothing if the setting does not exist.
    pub async fn remove(&self, name: SettingName, key: &KvKey) -> Result<()> {
        let Some(old) = self.current(key).await? else {
            return Ok(());
        };
        let notes = self.note(name, key, Some(&old), Map::new()).await?;
        let removed = self.expire(&old).await;
        self.keep_or_take_back(notes, removed).await
    }

    async fn current(&self, key: &KvKey) -> Result<Option<KvRecord>> {
        match self.kv.get(key).await {
            Ok(record) => Ok(Some(record)),
            Err(error) if error.kind == ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    async fn note(
        &self,
        name: SettingName,
        key: &KvKey,
        old: Option<&KvRecord>,
        new_value: Map<String, Value>,
    ) -> Result<[KvRecord; 2]> {
        let change = SettingChange {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: self.trace_id.clone(),
            setting: name,
            changed_by: self.user.clone(),
            changed_at: self.clock.now(),
            old_value: old.map(read_record).transpose()?.unwrap_or_default(),
            new_value,
        };
        let KvKey { partition, sort } = key;
        let id = format!("{}/{partition}/{sort}", self.trace_id.as_str());
        let log = own_log(&change).leave(self.kv, &id).await?;
        let key = kv_keys::setting_change(&change.changed_at, &self.trace_id, key);
        let value = serde_json::to_string(&change).expect("contract records are valid JSON");
        let version = self.kv.put_if_absent(&key, &value, None).await?;
        let note = KvRecord {
            key,
            value,
            version,
        };
        // The log can be gone already, if Ingest was faster. Then the note must still be taken back.
        Ok([note, log])
    }

    async fn keep_or_take_back(&self, notes: [KvRecord; 2], changed: Result<String>) -> Result<()> {
        match changed {
            Err(error) if error.kind == ErrorKind::Conflict => {
                for note in &notes {
                    self.expire(note).await?;
                }
                Err(error)
            }
            changed => changed.map(|_| ()),
        }
    }

    async fn expire(&self, record: &KvRecord) -> Result<String> {
        expire_record(self.kv, record, &self.clock.now()).await
    }
}

fn own_log(change: &SettingChange) -> OwnLog {
    let action = match (change.old_value.is_empty(), change.new_value.is_empty()) {
        (true, _) => "create",
        (false, false) => "update",
        (false, true) => "delete",
    };
    let fields = fields(&json!({
        "kind": "setting_change",
        "user": change.changed_by,
        "what": change.setting,
        "action": action,
        "old_value": change.old_value,
        "new_value": change.new_value,
    }));
    OwnLog::new(OwnSource::Audit, change.changed_at.clone(), fields)
}

/// Every change of a setting, from the oldest to the newest.
pub async fn setting_changes(kv: &dyn Kv) -> Result<Vec<SettingChange>> {
    all_records(kv, kv_keys::SETTING_CHANGES).await
}

fn fields(setting: &impl Serialize) -> Map<String, Value> {
    match serde_json::to_value(setting) {
        Ok(Value::Object(fields)) => fields,
        _ => unreachable!("every setting is a JSON object"),
    }
}
