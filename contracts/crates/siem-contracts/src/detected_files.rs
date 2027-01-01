//! Which files of events the detector is finished with. Until then nobody may delete them, because it reads the very files
//! that its messages name.

use std::sync::Arc;

use futures::future::try_join_all;

use crate::interfaces::{Clock, Kv, KvKey};
use crate::{BlobPath, ErrorKind, InterfaceError, Result, Timestamp, kv_keys};

/// A message can come again after the file is gone. It waits for at most 14 days in the queue of the committer and in that of the
/// detector, and as long again each time among the dead letters.
const KEEP_NOTES_DAYS: i64 = 60;
const DAY_MS: i64 = 24 * 60 * 60 * 1000;

#[derive(Clone)]
pub struct DetectedFiles {
    pub kv: Arc<dyn Kv>,
    pub clock: Arc<dyn Clock>,
}

impl DetectedFiles {
    /// Only after everybody knows of all that was found in them.
    pub async fn note(&self, files: &[BlobPath]) -> Result<()> {
        let expires_at = self.end_of_notes()?;
        try_join_all(files.iter().map(|file| self.note_one(file, &expires_at))).await?;
        Ok(())
    }

    async fn note_one(&self, file: &BlobPath, expires_at: &Timestamp) -> Result<()> {
        let key = kv_keys::detected_file(file);
        match self.kv.put_if_absent(&key, "true", Some(expires_at)).await {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            noted => noted.map(drop),
        }
    }

    /// In the order of the files.
    pub async fn are_noted(&self, files: &[BlobPath]) -> Result<Vec<bool>> {
        let keys: Vec<KvKey> = files.iter().map(kv_keys::detected_file).collect();
        let notes = self.kv.batch_get(&keys).await?;
        Ok(notes.iter().map(Option::is_some).collect())
    }

    fn end_of_notes(&self) -> Result<Timestamp> {
        let now = self.clock.now().unix_ms();
        let end = now.and_then(|now| Timestamp::from_unix_ms(now + KEEP_NOTES_DAYS * DAY_MS));
        end.map_err(|error| InterfaceError::new(ErrorKind::Permanent, error.to_string()))
    }
}
