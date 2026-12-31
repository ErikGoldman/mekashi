use siem_contracts::decisions::RecordState;
use siem_contracts::{
    BlobPath, ErrorKind, InterfaceError, RawObjectStatus, Result, SettingEditor, SettingName,
    SourceId, kv_keys,
};

/// A log that a person looked at and that no parser could read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnreadableRecord {
    pub source_id: SourceId,
    pub path: BlobPath,
    pub record_index: usize,
    /// The parser whose failure the person saw.
    pub promotion_seq: u64,
}

/// Does not keep the raw file for this log any longer. That cannot be undone. Fails with a conflict if a
/// newer parser has the file by now, because that one may understand the log. The history of the settings names the person.
///
/// The protocol V33 allows this at any time, but only as one step: nothing else may have changed.
pub async fn give_up(editor: &SettingEditor<'_>, record: &UnreadableRecord) -> Result<()> {
    let key = kv_keys::raw_object_status(&record.source_id, &record.path);
    let discard = |status| discard(status, record);
    editor
        .change(SettingName::GivenUpLog, &key, discard)
        .await?;
    Ok(())
}

fn discard(status: Option<RawObjectStatus>, record: &UnreadableRecord) -> Result<RawObjectStatus> {
    let not_found = || InterfaceError::new(ErrorKind::NotFound, "there is no such log");
    let mut status = status.ok_or_else(not_found)?;
    let mut states = status.record_states.states();
    let state = states.get_mut(record.record_index).ok_or_else(not_found)?;
    let is_as_seen = status.promotion_seq == record.promotion_seq && !status.deletion_started;
    if !is_as_seen || *state != RecordState::Pending {
        let message = "the log has changed since you looked at it";
        return Err(InterfaceError::new(ErrorKind::Conflict, message));
    }
    *state = RecordState::Discarded;
    status.record_states = states.into_iter().collect();
    Ok(status)
}
