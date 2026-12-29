use async_trait::async_trait;
use siem_contracts::decisions::{ParseOutput, Parsing, ParsingCall, ParsingReply, Services};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::Message;
use siem_contracts::raw_object::{RawObjectError, RawRecord, decompress};
use siem_contracts::settings::setting_for_source;
use siem_contracts::{
    BlobPath, ErrorKind, GroupFieldsSetting, Id, InterfaceError, ParsedBatch, RawObjectRef,
    SchemaVersion, Stage, StageStat, StagedFile, TableName, kv_keys,
};

use crate::ParseWorker;
use crate::parsed_object::{ParsedObject, parse_object};
use crate::staged_files::{StagedFileError, write_events, write_failures};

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
    failures: Option<StagedFile>,
    events: Option<ParsedBatch>,
}

#[derive(Debug, thiserror::Error)]
enum ServiceError {
    #[error("the message is not a raw object reference: {0}")]
    NotAReference(#[source] serde_json::Error),
    #[error(transparent)]
    Interface(#[from] InterfaceError),
    #[error(transparent)]
    RawObject(#[from] RawObjectError),
    #[error(transparent)]
    StagedFile(#[from] StagedFileError),
    #[error("parsing stopped: {0}")]
    Stopped(#[from] tokio::task::JoinError),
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
            ParsingCall::AnnounceFailures => self.announce_failures().await.map(done),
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
        let stored = self.worker.blobs.get(&reference.path).await?;
        let framed = decompress(&stored, &reference.sha256)?;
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
        let kv = &*self.worker.kv;
        let group_fields: Option<GroupFieldsSetting> =
            setting_for_source(kv, kv_keys::group_fields, &reference.source_id).await?;
        let group_fields = group_fields.map_or(Vec::new(), |setting| setting.group_fields);
        let records = records
            .into_iter()
            .map(|record| Ok((record.envelope_header()?, record)))
            .collect::<Result<_, RawObjectError>>()?;
        // Parsing takes only computing time, so it must not hold up other work on this thread.
        let parsed = tokio::task::spawn_blocking(move || {
            parse_object(records, &reference, &version, &group_fields)
        })
        .await?;
        let failed = parsed.failures.iter().map(|failure| failure.record_index);
        let output = ParseOutput {
            event_count: parsed.events.len() as u64,
            parsed: parsed.parsed.clone(),
            failed: failed.collect(),
        };
        self.current.parsed = Some(parsed);
        Ok(ParsingReply::Output(output))
    }

    async fn save_failures(&mut self) -> Result<(), ServiceError> {
        let (reference, parsed) = (self.reference()?, self.parsed()?);
        if parsed.failures.is_empty() {
            return Ok(());
        }
        let file = write_failures(&parsed.failures)?;
        let raw_object_id = &reference.raw_object_id;
        let (batch_id, staged_path) = self.stage("parse_failures", raw_object_id, &file).await?;
        self.current.failures = Some(StagedFile {
            schema_version: version_1(),
            trace_id: reference.trace_id.clone(),
            batch_id,
            table: TableName::ParseFailures,
            staged_path,
            row_count: parsed.failures.len() as u64,
        });
        Ok(())
    }

    async fn announce_failures(&self) -> Result<(), ServiceError> {
        if self.parsed()?.failures.is_empty() {
            return Ok(());
        }
        let staged = self.current.failures.as_ref();
        let message = to_json(staged.ok_or(ServiceError::Unknown)?);
        Ok(self.worker.staged_files.send(&message).await?)
    }

    async fn save_events(&mut self) -> Result<(), ServiceError> {
        let (reference, parsed) = (self.reference()?, self.parsed()?);
        let file = write_events(&parsed.events)?;
        let raw_object_id = &reference.raw_object_id;
        let (_, staged_path) = self.stage("events", raw_object_id, &file).await?;
        self.current.events = Some(ParsedBatch {
            schema_version: version_1(),
            trace_id: reference.trace_id.clone(),
            raw_object_id: raw_object_id.clone(),
            parser_id: parsed.parser_id.clone(),
            promotion_seq: parsed.promotion_seq,
            staged_path,
            event_count: parsed.events.len() as u64,
            failure_count: parsed.failures.len() as u64,
            is_replay: None,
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
    ) -> Result<(Id, BlobPath), ServiceError> {
        let digest = Id::try_from(sha256(file).to_string()).expect("hex digits");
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
        Ok((digest, path))
    }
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
