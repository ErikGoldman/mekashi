use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{
    DecisionProgram, MarkDecision, MarkFacts, ProgramFailure, RecordMarking, RecordState,
};
use siem_contracts::interfaces::{Disposition, Handler, Kv, Message};
use siem_contracts::settings::find_with_version;
use siem_contracts::{
    BlobPath, InterfaceError, ParsedBatch, RawObjectStatus, SourceId, kv_keys, unquoted,
};

/// Notes which records of a raw object are finished. The sweeper deletes the object only if all are, so
/// a wrong note would lose logs. The proved program V32 decides what to note.
///
/// As a stage, it takes each [`ParsedBatch`] whose events are in the table.
#[derive(Clone)]
pub struct RecordMarker {
    pub kv: Arc<dyn Kv>,
    pub program: Arc<dyn DecisionProgram<RecordMarking>>,
}

/// What a parser made of a raw object.
struct Outcome<'a> {
    source_id: &'a SourceId,
    path: &'a BlobPath,
    promotion_seq: u64,
    /// True for each record that gave events.
    parsed: Vec<bool>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MarkError {
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    Program(#[from] ProgramFailure),
    #[error("the raw object is deleted, or about to be")]
    Gone,
    #[error("the raw object does not have that many records")]
    Mismatch,
}

impl RecordMarker {
    /// Has to come before anything of this parser is handed on. Until its events are in the table, all
    /// records are waiting, so the raw object stays.
    pub(crate) async fn expect(
        &self,
        source_id: &SourceId,
        path: &BlobPath,
        promotion_seq: u64,
        record_count: usize,
    ) -> Result<(), MarkError> {
        let nothing_yet = Outcome {
            source_id,
            path,
            promotion_seq,
            parsed: vec![false; record_count],
        };
        self.note(nothing_yet).await
    }

    async fn note_stored(&self, batch: &ParsedBatch) -> Result<(), MarkError> {
        let states = batch.record_states.states().into_iter();
        let outcome = Outcome {
            source_id: &batch.source_id,
            path: &batch.raw_object_path,
            promotion_seq: batch.promotion_seq,
            parsed: states.map(|state| state == RecordState::Parsed).collect(),
        };
        self.note(outcome).await
    }

    /// Fails with a conflict if somebody else changed the status at the same time.
    async fn note(&self, outcome: Outcome<'_>) -> Result<(), MarkError> {
        let key = kv_keys::raw_object_status(outcome.source_id, outcome.path);
        let found = find_with_version::<RawObjectStatus>(&*self.kv, &key).await?;
        // Ingest creates it before anybody hears of the object, and the sweeper removes it last.
        let (mut status, version) = found.ok_or(MarkError::Gone)?;
        let facts = MarkFacts {
            deletion_started: status.deletion_started,
            marked_seq: status.promotion_seq,
            states: status.record_states.states(),
            batch_seq: outcome.promotion_seq,
            parsed: outcome.parsed,
        };
        match self.program.ask(&facts).await? {
            MarkDecision::Older => return Ok(()),
            MarkDecision::Gone => return Err(MarkError::Gone),
            MarkDecision::Mismatch => return Err(MarkError::Mismatch),
            MarkDecision::Write { states } => {
                status.record_states = states.into_iter().collect();
                status.promotion_seq = outcome.promotion_seq;
            }
        }
        let value = serde_json::to_string(&status).expect("a status is valid JSON");
        self.kv
            .compare_and_set(&key, &version, &value, None)
            .await?;
        Ok(())
    }
}

#[async_trait]
impl Handler for RecordMarker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut disposition = Disposition::default();
        for message in messages {
            let list = match serde_json::from_str(&message.body) {
                Ok(batch) => match self.note_stored(&batch).await {
                    Ok(()) | Err(MarkError::Gone) => &mut disposition.succeeded,
                    Err(MarkError::Mismatch) => {
                        tracing::error!(
                            source_id = batch.source_id.as_str(),
                            raw_object_id = batch.raw_object_id.as_str(),
                            parser_id = batch.parser_id.as_str(),
                            "alarm: these are not the records of the file"
                        );
                        &mut disposition.dead_letter
                    }
                    Err(error) => {
                        tracing::warn!(%error, "parsed records were not marked");
                        &mut disposition.retry
                    }
                },
                Err(error) => {
                    let (message_id, error) = (&message.message_id, unquoted(&error));
                    tracing::error!(message_id, error, "alarm: a parsed batch cannot be read");
                    &mut disposition.dead_letter
                }
            };
            list.push(message.message_id.clone());
        }
        disposition
    }
}
