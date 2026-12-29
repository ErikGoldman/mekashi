use async_trait::async_trait;
use serde::de::DeserializeOwned;
use siem_contracts::batch::BatchLog;
use siem_contracts::decisions::{BatchDisposition, DecisionProgram, SavedItem};
use siem_contracts::interfaces::{Disposition, Message};
use siem_contracts::{ErrorKind, Result};

/// The data is safe in blob storage, so it gets many tries before a person must look at it.
const MAX_ATTEMPTS: u32 = 20;

/// Commits what a kind of message asks for.
#[async_trait]
pub(crate) trait Committer: Sync {
    type Announcement: DeserializeOwned + Send + Sync;

    /// Identifies what the message asks to commit.
    fn item(announcement: &Self::Announcement) -> String;

    /// Commits all of them at once. Returns the ones that are now in the table, or that must not go
    /// there because the table has something newer.
    async fn commit(&self, announcements: &[Self::Announcement]) -> Result<Vec<SavedItem>>;
}

pub(crate) async fn handle<C: Committer>(
    committer: &C,
    disposition: &dyn DecisionProgram<BatchDisposition>,
    messages: &[Message],
) -> Disposition {
    let mut log = BatchLog::new(messages);
    let mut announcements = Vec::new();
    for (index, message) in messages.iter().enumerate() {
        match serde_json::from_str(&message.body) {
            Ok(announcement) => {
                log.tried(index, C::item(&announcement));
                announcements.push(announcement);
            }
            Err(error) => {
                tracing::warn!(%error, message_id = message.message_id, "not an announcement");
                log.unusable(index);
            }
        }
    }
    if !announcements.is_empty() {
        log.saved(commit_what_can_be(committer, &announcements).await);
    }
    log.dispose(disposition, MAX_ATTEMPTS).await
}

/// One announcement that can never be committed, for example because its file is damaged, must not
/// hold back the others.
async fn commit_what_can_be<C: Committer>(
    committer: &C,
    announcements: &[C::Announcement],
) -> Vec<SavedItem> {
    let error = match committer.commit(announcements).await {
        Ok(saved) => return saved,
        Err(error) => error,
    };
    tracing::warn!(%error, count = announcements.len(), "nothing was committed");
    let may_be_one_of_them = matches!(error.kind, ErrorKind::Permanent | ErrorKind::NotFound);
    let mut saved = Vec::new();
    if may_be_one_of_them && announcements.len() > 1 {
        for announcement in announcements.chunks(1) {
            match committer.commit(announcement).await {
                Ok(committed) => saved.extend(committed),
                Err(error) => {
                    tracing::warn!(%error, item = C::item(&announcement[0]), "not committed");
                }
            }
        }
    }
    saved
}
