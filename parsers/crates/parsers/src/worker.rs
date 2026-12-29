use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use siem_contracts::batch::run_stage;
use siem_contracts::decisions::{Parsing, StageProgram};
use siem_contracts::interfaces::{BlobStore, Disposition, Handler, Kv, Message, Queue};
use siem_contracts::settings::find_record;
use siem_contracts::{ActiveParser, Id, InterfaceError, SourceId, kv_keys};

use crate::parse_services::ParseServices;
use crate::runtime::Parser;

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
    /// Receives a [`ParsedBatch`](siem_contracts::ParsedBatch) for every raw object. Read by Storage.
    pub parsed: Arc<dyn Queue>,
    /// Receives a [`StagedFile`](siem_contracts::StagedFile) for failures. Read by Storage.
    pub staged_files: Arc<dyn Queue>,
    /// Receives a [`StageStat`](siem_contracts::StageStat) for every raw object. Read by Storage.
    pub stats: Arc<dyn Queue>,
    pub program: Arc<dyn StageProgram<Parsing>>,
    pub compiled: CompiledParsers,
}

/// Keeps the newest parser of each source, because compiling takes longer than most records do.
#[derive(Default)]
pub struct CompiledParsers(Mutex<HashMap<SourceId, Arc<ParserVersion>>>);

pub(crate) struct ParserVersion {
    pub parser_id: Id,
    pub promotion_seq: u64,
    /// The error says why no record can be parsed.
    pub parser: Result<Parser, String>,
}

#[async_trait]
impl Handler for ParseWorker {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let mut services = ParseServices::new(self, messages);
        run_stage(&*self.program, &mut services, messages).await
    }
}

impl ParseWorker {
    pub(crate) async fn active_version(
        &self,
        source_id: &SourceId,
    ) -> Result<Arc<ParserVersion>, InterfaceError> {
        let key = kv_keys::active_parser(source_id);
        let Some(active) = find_record::<ActiveParser>(&*self.kv, &key).await? else {
            return Ok(Arc::new(ParserVersion {
                parser_id: Id::try_from("none").expect("a valid ID"),
                promotion_seq: 0,
                parser: Err("the source has no parser".to_owned()),
            }));
        };
        let promotion_seq = active.promotion_seq.get();
        let known = self.compiled.0.lock().unwrap().get(source_id).cloned();
        if let Some(known) = known
            && known.promotion_seq == promotion_seq
        {
            return Ok(known);
        }
        let version = Arc::new(ParserVersion {
            parser_id: active.parser_id,
            promotion_seq,
            parser: Parser::compile(&active.program)
                .map_err(|report| format!("the parser does not compile: {report}")),
        });
        self.compiled
            .0
            .lock()
            .unwrap()
            .insert(source_id.clone(), version.clone());
        Ok(version)
    }
}
