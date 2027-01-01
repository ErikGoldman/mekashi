use std::marker::PhantomData;
use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use siem_contracts::decisions::{Committing, ParserVersion, StageProgram};
use siem_contracts::identity::sha256;
use siem_contracts::interfaces::{Disposition, Handler, Message};
use siem_contracts::table_parts::TablePart;
use siem_contracts::{
    CaseChange, CaseHistory, CostLogEntry, GroupReview, Result, Signal, SignalEntity, SnapshotId,
    StageStat, TableName,
};

use crate::Stores;
use crate::commit_log::{Changes, CommitLog, Item, NewestState};
use crate::committer::{Committer, handle};

/// Adds rows that nothing replaces later. Each key is added once, however often its message
/// arrives.
pub struct AppendCommitter<A> {
    log: CommitLog<AppendedKey>,
    program: Arc<dyn StageProgram<Committing>>,
    request: PhantomData<A>,
}

/// A message that asks for a row to be added.
pub trait Append: DeserializeOwned + Send + Sync + 'static {
    const TABLE: TableName;
    /// The same for a retry of the same row.
    fn key(&self) -> String;
    fn row(&self) -> serde_json::Value;
}

impl Append for StageStat {
    const TABLE: TableName = TableName::StageStats;

    fn key(&self) -> String {
        let source_id = self.source_id.as_str();
        format!("{}/{source_id}/{}", self.stage, self.stat_id.as_str())
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a stat is valid JSON")
    }
}

impl Append for Signal {
    const TABLE: TableName = TableName::Signals;

    fn key(&self) -> String {
        self.signal_id.to_string()
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a signal is valid JSON")
    }
}

impl Append for SignalEntity {
    const TABLE: TableName = TableName::SignalEntities;

    /// The value can be any text, of any length.
    fn key(&self) -> String {
        let (signal_id, entity_type) = (self.signal_id.as_str(), self.entity_type.as_str());
        let value = sha256(self.entity_value.as_bytes());
        format!("{signal_id}/{entity_type}/{}", value.as_str())
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("an entity is valid JSON")
    }
}

impl Append for GroupReview {
    const TABLE: TableName = TableName::GroupReviews;

    /// The scorer and the group reviewer both write about the same signal and score, so the result tells them
    /// apart. A retry can find another score, because the group has changed. That is another review.
    fn key(&self) -> String {
        let (start, trace_id) = (self.window_start.as_str(), self.trace_id.as_str());
        let entity = format!(
            "{}/{}",
            self.entity_type.as_str(),
            self.entity_value.as_str()
        );
        let score = u64::from(self.math_score);
        let result = self.model_result;
        format!(
            "{}/{start}/{trace_id}/{score}/{result}",
            sha256(entity.as_bytes()).as_str()
        )
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a review is valid JSON")
    }
}

impl Append for CaseHistory {
    const TABLE: TableName = TableName::CaseHistory;

    /// Everything but the trace and the time, which are others if Scoring tries again. The other changes can happen
    /// to a case many times, and only their times tell them apart. A retry keeps those.
    fn key(&self) -> String {
        let time = match self.change {
            CaseChange::Opened | CaseChange::SignalsAdded | CaseChange::Merged => "",
            CaseChange::ReportReceived
            | CaseChange::VerdictRecorded
            | CaseChange::Closed
            | CaseChange::Reopened => self.changed_at.as_str(),
        };
        let signal_ids: Vec<&str> = self.signal_ids.iter().map(|id| id.as_str()).collect();
        let signals = sha256(signal_ids.join("/").as_bytes());
        let merged_into = self
            .merged_into_case_id
            .as_ref()
            .map_or("", |id| id.as_str());
        let case_id = self.case_id.as_str();
        format!(
            "{case_id}/{}/{}/{merged_into}/{time}",
            self.change,
            signals.as_str()
        )
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a change is valid JSON")
    }
}

impl Append for CostLogEntry {
    const TABLE: TableName = TableName::CostLog;

    fn key(&self) -> String {
        self.cost_id.to_string()
    }

    fn row(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("a cost is valid JSON")
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct AppendedKey(String);

impl Item for AppendedKey {
    fn key(&self) -> &str {
        &self.0
    }

    /// Nothing replaces the rows, so there is only one version of them.
    fn version(&self) -> ParserVersion {
        ParserVersion {
            parser_id: String::new(),
            promotion_seq: 0,
        }
    }
}

impl<A: Append> AppendCommitter<A> {
    pub fn new(stores: Stores, program: Arc<dyn StageProgram<Committing>>) -> Self {
        Self {
            log: CommitLog::new(stores, TablePart::first_of(A::TABLE)),
            program,
            request: PhantomData,
        }
    }
}

#[async_trait]
impl<A: Append> Committer for AppendCommitter<A> {
    type Request = A;
    type Item = AppendedKey;

    fn log(&self) -> &CommitLog<AppendedKey> {
        &self.log
    }

    fn item(request: &A) -> AppendedKey {
        AppendedKey(request.key())
    }

    fn changes(requests: &[&A], _: &NewestState<'_, AppendedKey>) -> Changes<AppendedKey> {
        Changes {
            files: Vec::new(),
            rows: requests.iter().map(|request| request.row()).collect(),
            replaced: Vec::new(),
            items: requests.iter().map(|request| Self::item(request)).collect(),
        }
    }

    /// No stage waits for these rows.
    async fn announce(&self, stored: &[(&A, &SnapshotId)]) -> Result<Vec<bool>> {
        Ok(vec![true; stored.len()])
    }
}

#[async_trait]
impl<A: Append> Handler for AppendCommitter<A> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        handle(self, &*self.program, messages).await
    }
}
