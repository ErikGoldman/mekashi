use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{
    ParseOutput, Parsing, ParsingCall, ParsingReply, Services, StageProgram,
};
use siem_contracts::interfaces::{BlobStore, Message};
use siem_contracts::raw_object::RawRecord;
use siem_contracts::{GroupField, RawObjectRef};

use super::comparison::Comparison;
use crate::parse_services::{ServiceError, load_raw_file, parse_object};
use crate::worker::ParserVersion;

/// Lets the proved parse worker run on raw files, and gives it both parsers instead of one. Nothing is saved
/// or announced, although it is told so.
struct Trial<'a> {
    blobs: &'a dyn BlobStore,
    raw_files: &'a [RawObjectRef],
    old: Arc<ParserVersion>,
    new: Arc<ParserVersion>,
    group_fields: Vec<GroupField>,
    current: Option<&'a RawObjectRef>,
    comparison: Comparison,
}

/// Also returns whether every record became events or a failure with the new parser. The program finds that out.
pub(super) async fn try_on_raw_files(
    program: &dyn StageProgram<Parsing>,
    blobs: &dyn BlobStore,
    raw_files: &[RawObjectRef],
    (old, new): (Arc<ParserVersion>, Arc<ParserVersion>),
    group_fields: Vec<GroupField>,
) -> (bool, Comparison) {
    let mut trial = Trial {
        blobs,
        raw_files,
        old,
        new,
        group_fields,
        current: None,
        comparison: Comparison::default(),
    };
    let messages: Vec<Message> = raw_files.iter().map(first_delivery).collect();
    let disposition = run_stage(program, &mut trial, &messages).await;
    let is_complete = disposition.succeeded.len() == raw_files.len();
    (is_complete, trial.comparison)
}

fn first_delivery(reference: &RawObjectRef) -> Message {
    Message {
        message_id: reference.raw_object_id.to_string(),
        body: serde_json::to_string(reference).expect("a reference is valid JSON"),
        attempt: 1,
    }
}

#[async_trait]
impl Services<Parsing> for Trial<'_> {
    async fn answer(&mut self, call: ParsingCall) -> ParsingReply {
        let result = match call {
            ParsingCall::Load { message } => self.load(message).await,
            ParsingCall::Parse { records } => self.parse(records).await,
            ParsingCall::SaveFailures
            | ParsingCall::NoteFailures
            | ParsingCall::SaveEvents
            | ParsingCall::AnnounceEvents
            | ParsingCall::CountRecords => Ok(ParsingReply::Done),
        };
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, "a new parser was not tried on a raw file");
            ParsingReply::NotDone
        })
    }
}

impl Trial<'_> {
    async fn load(&mut self, index: u32) -> Result<ParsingReply, ServiceError> {
        let reference = self.raw_files.get(index as usize);
        let reference = reference.ok_or(ServiceError::Unknown)?;
        self.current = Some(reference);
        Ok(ParsingReply::RawFile {
            record_count: reference.record_count,
            framed: load_raw_file(self.blobs, reference).await?,
        })
    }

    async fn parse(&mut self, records: Vec<RawRecord>) -> Result<ParsingReply, ServiceError> {
        let reference = self.current.ok_or(ServiceError::Unknown)?.clone();
        let read_by = |version: &Arc<ParserVersion>| {
            let group_fields = self.group_fields.clone();
            parse_object(
                records.clone(),
                reference.clone(),
                version.clone(),
                group_fields,
            )
        };
        let (before, after) = (read_by(&self.old).await?, read_by(&self.new).await?);
        self.comparison.add(&before, &after);
        Ok(ParsingReply::Output(ParseOutput::from(&after)))
    }
}
