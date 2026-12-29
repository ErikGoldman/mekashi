use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{
    BatchDisposition, CommitFacts, CommitPlan, CommitPlanner, DecisionProgram, ParserVersion,
    SavedItem,
};
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue};
use siem_contracts::{
    BatchCommitted, ErrorKind, Id, InterfaceError, ParsedBatch, Result, SchemaVersion, SnapshotId,
    TableName,
};

use crate::commit_log::{Changes, CommitLog, Item, NewestState};
use crate::committer::{Committer, handle};
use crate::{CommittedFile, Tables};

/// Commits the events of each parsed raw object. V4 decides whether they are added, replace those
/// of an older parser, or come too late.
pub struct EventCommitter {
    log: CommitLog<ActiveVersion>,
    planner: Arc<dyn DecisionProgram<CommitPlanner>>,
    disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
    /// Receives a [`BatchCommitted`] once the events of a raw object are visible.
    committed: Arc<dyn Queue>,
}

/// Which parser made the events of a raw object that are in the table.
#[derive(Clone, Serialize, Deserialize)]
struct ActiveVersion {
    raw_object_id: Id,
    parser_id: Id,
    promotion_seq: u64,
}

impl Item for ActiveVersion {
    fn key(&self) -> &str {
        &self.raw_object_id
    }
}

impl ActiveVersion {
    fn of(batch: &ParsedBatch) -> Self {
        Self {
            raw_object_id: batch.raw_object_id.clone(),
            parser_id: batch.parser_id.clone(),
            promotion_seq: batch.promotion_seq,
        }
    }

    fn as_fact(&self) -> ParserVersion {
        ParserVersion {
            parser_id: self.parser_id.to_string(),
            promotion_seq: self.promotion_seq,
        }
    }
}

/// What one commit will do. A batch can hold several versions of one raw object.
#[derive(Default)]
struct Plan<'a> {
    added: BTreeMap<&'a Id, &'a ParsedBatch>,
    replaced: BTreeSet<&'a Id>,
    /// Those that V4 has decided on.
    settled: Vec<&'a ParsedBatch>,
}

impl EventCommitter {
    pub fn new(
        tables: Arc<dyn Tables>,
        planner: Arc<dyn DecisionProgram<CommitPlanner>>,
        disposition: Arc<dyn DecisionProgram<BatchDisposition>>,
        committed: Arc<dyn Queue>,
    ) -> Self {
        Self {
            log: CommitLog::new(tables, TableName::Events),
            planner,
            disposition,
            committed,
        }
    }

    async fn plan<'a>(
        &self,
        table: &NewestState<'_, ActiveVersion>,
        batches: &'a [ParsedBatch],
    ) -> Result<Plan<'a>> {
        let mut plan = Plan::default();
        for batch in batches {
            let raw_object_id = &batch.raw_object_id;
            let active = match plan.added.get(raw_object_id) {
                Some(added) => Some(ActiveVersion::of(added)),
                None => table.find(raw_object_id).map(|landed| landed.item.clone()),
            };
            let facts = CommitFacts {
                active: active.as_ref().map(ActiveVersion::as_fact),
                incoming: ActiveVersion::of(batch).as_fact(),
            };
            let decision = self.planner.ask(&facts).await.map_err(|error| {
                InterfaceError::new(ErrorKind::Retryable, format!("commit planner: {error}"))
            })?;
            match decision {
                CommitPlan::Append => {
                    plan.added.insert(raw_object_id, batch);
                }
                CommitPlan::Replace => {
                    plan.added.insert(raw_object_id, batch);
                    plan.replaced.insert(raw_object_id);
                }
                CommitPlan::Skip => {}
                CommitPlan::Inconsistent => {
                    let raw_object_id = raw_object_id.as_str();
                    tracing::error!(raw_object_id, ?facts, "alarm: two parsers have one number");
                    continue;
                }
            }
            plan.settled.push(batch);
        }
        Ok(plan)
    }

    /// Also for events that were in the table already, because the process that committed them may
    /// have stopped before it said so.
    async fn announce(&self, batch: &ParsedBatch, snapshot_id: &SnapshotId) -> Result<()> {
        let announcement = BatchCommitted {
            schema_version: SchemaVersion::try_from(1).expect("version 1 exists"),
            trace_id: batch.trace_id.clone(),
            table: TableName::Events,
            raw_object_id: batch.raw_object_id.clone(),
            snapshot_id: snapshot_id.clone(),
            is_replay: batch.is_replay.unwrap_or(false),
        };
        let message = serde_json::to_string(&announcement).expect("it is valid JSON");
        self.committed.send(&message).await
    }
}

impl Plan<'_> {
    fn changes(&self) -> Changes<ActiveVersion> {
        let added = || self.added.values().copied();
        Changes {
            files: added()
                .map(|batch| CommittedFile {
                    path: batch.staged_path.clone(),
                    row_count: batch.event_count,
                })
                .collect(),
            rows: Vec::new(),
            replaced_raw_objects: self.replaced.iter().copied().cloned().collect(),
            items: added().map(ActiveVersion::of).collect(),
        }
    }
}

#[async_trait]
impl Committer for EventCommitter {
    type Announcement = ParsedBatch;

    fn item(batch: &ParsedBatch) -> String {
        batch.staged_path.to_string()
    }

    async fn commit(&self, batches: &[ParsedBatch]) -> Result<Vec<SavedItem>> {
        let mut table = self.log.newest().await?;
        let plan = self.plan(&table, batches).await?;
        if !plan.added.is_empty() {
            table.commit(plan.changes()).await?;
        }
        let mut saved = Vec::new();
        for batch in &plan.settled {
            let landed = table
                .find(&batch.raw_object_id)
                .expect("V4 skips a batch only if the table has another");
            if landed.item.promotion_seq == batch.promotion_seq {
                self.announce(batch, &landed.snapshot_id).await?;
            }
            saved.push(SavedItem {
                item: Self::item(batch).into(),
                receipt: landed.snapshot_id.as_bytes().to_vec(),
            });
        }
        Ok(saved)
    }
}

#[async_trait]
impl Handler for EventCommitter {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.disposition, messages).await
    }
}
