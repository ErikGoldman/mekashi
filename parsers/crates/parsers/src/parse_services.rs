use std::sync::Arc;

use async_trait::async_trait;
use siem_contracts::decisions::{ParseOutput, Parsing, ParsingCall, ParsingReply, Services};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{BlobStore, Kv, Message};
use siem_contracts::raw_object::{RawObjectError, RawRecord, decompress};
use siem_contracts::settings::setting_for_source;
use siem_contracts::{
    BlobPath, EnvelopeHeader, ErrorKind, GroupField, GroupFieldsSetting, Id, InterfaceError,
    ParsedBatch, RawObjectRef, SchemaVersion, SourceId, Stage, StageStat, kv_keys,
};

use crate::ParseWorker;
use crate::parsed_object::{ParsedObject, to_parsed_object};
use crate::record_marker::MarkError;
use crate::repair::note_unread;
use crate::staged_files::{StagedFileError, write_events, write_failures};
use crate::worker::{ParserVersion, active_seq};

/// Carries out what the program asks for while it handles one batch. Every step can be repeated.
pub(crate) struct ParseServices<'a> {
    worker: &'a ParseWorker,
    messages: &'a [Message],
    current: Current,
}

/// What is there of the raw object that was loaded last. A step without the one before it is an error.
#[derive(Default)]
struct Current {
    reference: Option<RawObjectRef>,
    parsed: Option<ParsedObject>,
    failures_path: Option<BlobPath>,
    events: Option<ParsedBatch>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ServiceError {
    #[error("the message is not a raw object reference: {0}")]
    NotAReference(#[source] serde_json::Error),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    RawObject(#[from] RawObjectError),
    #[error(transparent)]
    StagedFile(#[from] StagedFileError),
    #[error(transparent)]
    Mark(#[from] MarkError),
    #[error("parsing stopped: {0}")]
    Stopped(#[from] tokio::task::JoinError),
    #[error("a newer parser is there, so the raw object is parsed again")]
    Outdated,
    #[error("the program asked for a message or a step that does not exist")]
    Unknown,
}

#[async_trait]
impl Services<Parsing> for ParseServices<'_> {
    async fn answer(&mut self, call: ParsingCall) -> ParsingReply {
        let result = match call {
            ParsingCall::Load { message } => self.load(message).await,
            ParsingCall::Parse { records } => self.parse(records).await,
            ParsingCall::SaveFailures => self.save_failures().await.map(done),
            ParsingCall::NoteFailures => self.note_failures().await.map(done),
            ParsingCall::SaveEvents => self.save_events().await.map(done),
            ParsingCall::AnnounceEvents => self.announce_events().await.map(done),
            ParsingCall::CountRecords => self.count_records().await.map(done),
        };
        result.unwrap_or_else(|error| {
            tracing::warn!(%error, "a raw object was not parsed");
            match error {
                ServiceError::NotAReference(_) => ParsingReply::Unusable,
                _ => ParsingReply::NotDone,
            }
        })
    }
}

fn done((): ()) -> ParsingReply {
    ParsingReply::Done
}

impl<'a> ParseServices<'a> {
    pub(crate) fn new(worker: &'a ParseWorker, messages: &'a [Message]) -> Self {
        Self {
            worker,
            messages,
            current: Current::default(),
        }
    }

    async fn load(&mut self, index: u32) -> Result<ParsingReply, ServiceError> {
        self.current = Current::default();
        let message = self.messages.get(index as usize);
        let message = message.ok_or(ServiceError::Unknown)?;
        let reference: RawObjectRef =
            serde_json::from_str(&message.body).map_err(ServiceError::NotAReference)?;
        let framed = load_raw_file(&*self.worker.blobs, &reference).await?;
        let record_count = reference.record_count;
        self.current.reference = Some(reference);
        Ok(ParsingReply::RawFile {
            record_count,
            framed,
        })
    }

    async fn parse(&mut self, records: Vec<RawRecord>) -> Result<ParsingReply, ServiceError> {
        let reference = self.reference()?.clone();
        let version = self.worker.active_version(&reference.source_id).await?;
        let group_fields = group_fields(&*self.worker.kv, &reference.source_id).await?;
        let parsed = parse_object(records, reference, version, group_fields).await?;
        self.expect_results(&parsed).await?;
        let output = ParseOutput::from(&parsed);
        self.current.parsed = Some(parsed);
        Ok(ParsingReply::Output(output))
    }

    async fn expect_results(&self, parsed: &ParsedObject) -> Result<(), ServiceError> {
        let RawObjectRef {
            source_id, path, ..
        } = self.reference()?;
        let marker = &self.worker.marker;
        let record_count = parsed.record_states().len();
        Ok(marker
            .expect(source_id, path, parsed.promotion_seq, record_count)
            .await?)
    }

    /// Also when there are none, because those of an older parser must go.
    async fn save_failures(&mut self) -> Result<(), ServiceError> {
        let (reference, parsed) = (self.reference()?, self.parsed()?);
        let file = write_failures(&parsed.failures)?;
        let raw_object_id = &reference.raw_object_id;
        self.current.failures_path =
            Some(self.stage("parse_failures", raw_object_id, &file).await?);
        Ok(())
    }

    /// A newer parser that went live before this note was there did not get this raw file again, so the raw file has to
    /// be parsed with it now. If one goes live after the note, the repairer sees the note.
    async fn note_failures(&self) -> Result<(), ServiceError> {
        let (reference, parsed) = (self.reference()?, self.parsed()?);
        if parsed.failures.is_empty() {
            return Ok(());
        }
        let RawObjectRef {
            source_id,
            trace_id,
            ..
        } = reference;
        let kv = &*self.worker.kv;
        note_unread(
            kv,
            source_id,
            trace_id,
            parsed.promotion_seq,
            &parsed.causes,
        )
        .await?;
        match active_seq(kv, source_id).await? == parsed.promotion_seq {
            true => Ok(()),
            false => Err(ServiceError::Outdated),
        }
    }

    async fn save_events(&mut self) -> Result<(), ServiceError> {
        let (reference, parsed) = (self.reference()?, self.parsed()?);
        let file = write_events(&parsed.events)?;
        let raw_object_id = &reference.raw_object_id;
        let staged_path = self.stage("events", raw_object_id, &file).await?;
        let failures_path = self.current.failures_path.clone();
        self.current.events = Some(ParsedBatch {
            schema_version: version_1(),
            trace_id: reference.trace_id.clone(),
            source_id: reference.source_id.clone(),
            raw_object_id: raw_object_id.clone(),
            raw_object_path: reference.path.clone(),
            parser_id: parsed.parser_id.clone(),
            promotion_seq: parsed.promotion_seq,
            staged_path,
            failures_path: failures_path.ok_or(ServiceError::Unknown)?,
            event_count: parsed.events.len() as u64,
            failure_count: parsed.failures.len() as u64,
            record_states: parsed.record_states(),
            is_replay: reference.is_replay,
        });
        Ok(())
    }

    async fn announce_events(&self) -> Result<(), ServiceError> {
        let batch = self.current.events.as_ref();
        let message = to_json(batch.ok_or(ServiceError::Unknown)?);
        Ok(self.worker.parsed.send(&message).await?)
    }

    async fn count_records(&self) -> Result<(), ServiceError> {
        let message = to_json(&stat(self.reference()?, self.parsed()?));
        Ok(self.worker.stats.send(&message).await?)
    }

    fn reference(&self) -> Result<&RawObjectRef, ServiceError> {
        self.current.reference.as_ref().ok_or(ServiceError::Unknown)
    }

    fn parsed(&self) -> Result<&ParsedObject, ServiceError> {
        self.current.parsed.as_ref().ok_or(ServiceError::Unknown)
    }

    /// The name has the digest of the content, so a file that exists already is this very file.
    async fn stage(
        &self,
        table: &str,
        raw_object_id: &Id,
        file: &[u8],
    ) -> Result<BlobPath, ServiceError> {
        let digest = sha256(file);
        let path = format!(
            "staged/{table}/{}/{}.parquet",
            raw_object_id.as_str(),
            digest.as_str()
        );
        let path = BlobPath::try_from(path).expect("IDs are safe in a path");
        match self.worker.blobs.put_new(&path, file).await {
            Err(error) if error.kind == ErrorKind::Conflict => {}
            written => written?,
        }
        Ok(path)
    }
}

impl From<&ParsedObject> for ParseOutput {
    fn from(parsed: &ParsedObject) -> Self {
        let failed = parsed.failures.iter().map(|failure| failure.record_index);
        Self {
            event_count: parsed.events.len() as u64,
            parsed: parsed.parsed.clone(),
            failed: failed.collect(),
        }
    }
}

pub(crate) async fn load_raw_file(
    blobs: &dyn BlobStore,
    reference: &RawObjectRef,
) -> Result<Vec<u8>, ServiceError> {
    let stored = blobs.get(&reference.path).await?;
    Ok(decompress(&stored, &reference.sha256)?)
}

pub(crate) async fn group_fields(
    kv: &dyn Kv,
    source_id: &SourceId,
) -> Result<Vec<GroupField>, InterfaceError> {
    let setting: Option<GroupFieldsSetting> =
        setting_for_source(kv, kv_keys::group_fields, source_id).await?;
    Ok(setting.map_or(Vec::new(), |setting| setting.group_fields))
}

pub(crate) async fn parse_object(
    records: Vec<RawRecord>,
    reference: RawObjectRef,
    version: Arc<ParserVersion>,
    group_fields: Vec<GroupField>,
) -> Result<ParsedObject, ServiceError> {
    let results = version.read_all(&records).await?;
    let records = with_headers(records)?;
    // There can be many events, and they must not hold up other work on this thread.
    let parsed = tokio::task::spawn_blocking(move || {
        to_parsed_object(records, results, &reference, &version, &group_fields)
    });
    Ok(parsed.await?)
}

fn with_headers(
    records: Vec<RawRecord>,
) -> Result<Vec<(EnvelopeHeader, RawRecord)>, RawObjectError> {
    let with_header = |record: RawRecord| Ok((record.envelope_header()?, record));
    records.into_iter().map(with_header).collect()
}

fn stat(reference: &RawObjectRef, parsed: &ParsedObject) -> StageStat {
    let failures = parsed.failures.len() as u64;
    let id = format!(
        "{}-{}",
        reference.raw_object_id.as_str(),
        parsed.promotion_seq
    );
    StageStat {
        schema_version: version_1(),
        trace_id: reference.trace_id.clone(),
        stat_id: Id::try_from(id).expect("an ID, a hyphen and a number"),
        stage: Stage::Parse,
        source_id: reference.source_id.clone(),
        window: parsed.window.clone(),
        records_in: reference.record_count,
        records_out: reference.record_count - failures,
        failures,
        skipped: 0,
        bytes: parsed.bytes,
    }
}

pub(crate) fn version_1() -> SchemaVersion {
    SchemaVersion::try_from(1).expect("version 1 exists")
}

fn to_json(record: &impl serde::Serialize) -> String {
    serde_json::to_string(record).expect("contract records are valid JSON")
}
