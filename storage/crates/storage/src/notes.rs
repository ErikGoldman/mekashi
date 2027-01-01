use std::sync::Arc;

use serde::{Deserialize, Serialize};
use siem_contracts::interfaces::{Kv, KvKey, KvRecord};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{ErrorKind, InterfaceError, Result, SnapshotId, kv_keys};

use crate::commit_log::Item;

/// What was in the commits that a table does not list any more. There is one note for each key, about its newest item.
pub(crate) struct Notes {
    pub kv: Arc<dyn Kv>,
    pub table: TablePart,
}

/// An item, and the snapshot that brought it into the table.
#[derive(Clone, Serialize, Deserialize)]
pub(crate) struct Landed<I> {
    pub item: I,
    pub snapshot_id: SnapshotId,
}

impl Notes {
    /// Of the keys that have a note.
    pub async fn find<I: Item>(&self, keys: &[&str]) -> Result<Vec<Landed<I>>> {
        let keys: Vec<KvKey> = keys.iter().map(|key| self.key(key)).collect();
        let found = self.kv.batch_get(&keys).await?;
        found.iter().flatten().map(read).collect()
    }

    /// Never replaces a newer one, because others can note at the same time.
    pub async fn note<I: Item>(&self, landed: &Landed<I>) -> Result<()> {
        let key = self.key(landed.item.key());
        let value = serde_json::to_string(landed).expect("an item is valid JSON");
        match self.kv.put_if_absent(&key, &value, None).await {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            written => return written.map(drop),
        }
        let known = self.kv.get(&key).await?;
        let version = read::<I>(&known)?.item.version();
        if version.promotion_seq >= landed.item.version().promotion_seq {
            return Ok(());
        }
        let replaced = self.kv.compare_and_set(&key, &known.version, &value, None);
        replaced.await.map(drop)
    }

    fn key(&self, key: &str) -> KvKey {
        kv_keys::stored_rows(self.table, key)
    }
}

fn read<I: Item>(record: &KvRecord) -> Result<Landed<I>> {
    serde_json::from_str(&record.value).map_err(|error| {
        let message = format!("the note {} is damaged: {error}", record.key.partition);
        InterfaceError::new(ErrorKind::Permanent, message)
    })
}
