use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Parsing, StageProgram};
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::raw_object::RawRecord;
use siem_contracts::settings::find_record;
use siem_contracts::table_parts::PerPart;
use siem_contracts::{ActiveParser, EventSettings, Id, InterfaceError, SourceId, kv_keys};
use storage::RowWriter;

use crate::event_settings::AllEventSettings;
use crate::parse_services::ParseServices;
use crate::record_marker::RecordMarker;
use crate::sandbox::{RecordResult, Sandbox, SandboxedParser};

/// Parses each announced raw object and stages the result for Storage.
///
/// The proved program `core/parse_worker` runs the stage. It unpacks the object, hands on nothing unless
/// every record is accounted for, and takes the steps in order. [`ParseServices`] carries the steps out.
///
/// Every record becomes at least one event or a [`ParseFailure`](siem_contracts::ParseFailure). A source
/// without a usable parser gets failures too, so that its data is kept and can be parsed later.
pub struct ParseWorker {
    pub kv: Arc<dyn Kv>,
    pub blobs: Arc<dyn BlobStore>,
    pub rows: RowWriter,
    /// Receives a [`ParsedBatch`](siem_contracts::ParsedBatch) for every raw object of this part. Read by Storage.
    pub parsed: PerPart<Arc<dyn Queue>>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub marker: RecordMarker,
    pub program: Arc<dyn StageProgram<Parsing>>,
    pub compiled: CompiledParsers,
    /// Where the programs of the parsers run.
    pub sandbox: Sandbox,
}

/// Keeps the newest parser of each source, because compiling takes longer than most records do.
#[derive(Default)]
pub struct CompiledParsers(Mutex<HashMap<SourceId, Arc<ParserVersion>>>);

pub(crate) struct ParserVersion {
    pub parser_id: Id,
    pub promotion_seq: u64,
    pub settings: EventSettings,
    /// The error says why no record can be parsed.
    pub parser: Result<SandboxedParser, String>,
}

impl ParserVersion {
    /// Fails only if there is no sandbox.
    pub async fn compile(sandbox: &Sandbox, parser: &ActiveParser) -> Result<Self, InterfaceError> {
        let compiled = sandbox.compile(&parser.program).await?;
        Ok(Self {
            parser_id: parser.parser_id.clone(),
            promotion_seq: parser.promotion_seq.get(),
            settings: parser.settings.clone(),
            parser: compiled.map_err(|report| format!("the parser does not compile: {report}")),
        })
    }

    /// For a source without a parser.
    pub fn none(settings: EventSettings) -> Self {
        Self {
            parser_id: Id::try_from("none").expect("a valid ID"),
            promotion_seq: 0,
            settings,
            parser: Err("the source has no parser".to_owned()),
        }
    }

    /// Has a result for each record, in the same order.
    pub async fn read_all(
        &self,
        records: &[RawRecord],
    ) -> Result<Vec<RecordResult>, InterfaceError> {
        match &self.parser {
            Ok(parser) => parser.parse_all(records).await,
            Err(reason) => Ok(records.iter().map(|_| Err(reason.clone())).collect()),
        }
    }
}

#[async_trait]
impl Handler for ParseWorker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = ParseServices::new(self, messages);
        run_stage(&*self.program, &mut services, messages).await
    }
}

/// 0 if the source has no parser.
pub(crate) async fn active_seq(kv: &dyn Kv, source_id: &SourceId) -> Result<u64, InterfaceError> {
    let active: Option<ActiveParser> = find_record(kv, &kv_keys::active_parser(source_id)).await?;
    Ok(active.map_or(0, |parser| parser.promotion_seq.get()))
}

impl ParseWorker {
    pub(crate) async fn active_version(
        &self,
        source_id: &SourceId,
    ) -> Result<Arc<ParserVersion>, InterfaceError> {
        let key = kv_keys::active_parser(source_id);
        let Some(active) = find_record::<ActiveParser>(&*self.kv, &key).await? else {
            // Nothing is read, so nothing depends on them.
            let settings = AllEventSettings::load(&*self.kv).await?.of(source_id);
            return Ok(Arc::new(ParserVersion::none(settings)));
        };
        let promotion_seq = active.promotion_seq.get();
        let known = self.compiled.0.lock().unwrap().get(source_id).cloned();
        if let Some(known) = known
            && known.promotion_seq == promotion_seq
        {
            return Ok(known);
        }
        let version = Arc::new(ParserVersion::compile(&self.sandbox, &active).await?);
        self.compiled
            .0
            .lock()
            .unwrap()
            .insert(source_id.clone(), version.clone());
        Ok(version)
    }
}
