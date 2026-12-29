//! Writes down what really happened between Storage, its queue and the events table, below all
//! disturbances. V20 then checks it against the protocol that is proved to lose nothing.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde::Deserialize;
use siem_contracts::decisions::{
    DecisionProgram, ParserVersion, StepKind, TraceFacts, TraceStep, TraceVerdict,
};
use siem_contracts::interfaces::{Disposition, Handler, Message, Queue, SendFailure};
use siem_contracts::testing::UnverifiedCommitTrace;
use siem_contracts::{BatchCommitted, Id, Result, SnapshotId, TableName};
use storage::{Commit, PastCommits, Tables};

#[derive(Default)]
pub struct Journal {
    entries: Mutex<Vec<Entry>>,
}

/// In the order in which they took effect.
#[derive(Clone, Debug)]
enum Entry {
    Sent(Item),
    CommitTried {
        base: Option<SnapshotId>,
        items: Vec<Item>,
        /// Absent if the table refused.
        landed: Option<SnapshotId>,
    },
    Announced {
        raw_object_id: Id,
        snapshot_id: SnapshotId,
    },
    Finished(Item),
}

/// The events of one raw object, as a commit names them.
#[derive(Clone, Debug, Deserialize)]
struct Item {
    raw_object_id: Id,
    #[serde(flatten)]
    version: ParsedBy,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
struct ParsedBy {
    promotion_seq: u64,
    parser_id: Id,
}

impl Journal {
    fn write(&self, entry: Entry) {
        self.entries.lock().unwrap().push(entry);
    }

    /// Panics unless every raw object went through the protocol, and no message was left.
    pub async fn check(&self) {
        let entries = self.entries.lock().unwrap().clone();
        let raw_object_ids: BTreeSet<&Id> = entries.iter().filter_map(Entry::asks_for).collect();
        assert!(!raw_object_ids.is_empty());
        for raw_object_id in raw_object_ids {
            let steps = History::new(raw_object_id).steps(&entries);
            let of_kind = |kind| -> BTreeSet<(u64, &str)> {
                let steps = steps.iter().filter(|step| step.kind == kind);
                let versions = steps.map(|step| &step.version);
                versions.map(|v| (v.promotion_seq, &*v.parser_id)).collect()
            };
            assert_eq!(of_kind(StepKind::Sent), of_kind(StepKind::Finished));
            let trace = TraceFacts { steps };
            let verdict = UnverifiedCommitTrace.ask(&trace).await.unwrap();
            assert_eq!(
                verdict,
                TraceVerdict::Follows,
                "{raw_object_id:?} {trace:#?}"
            );
        }
    }
}

impl Entry {
    fn asks_for(&self) -> Option<&Id> {
        match self {
            Entry::Sent(item) => Some(&item.raw_object_id),
            _ => None,
        }
    }
}

/// What the journal says about one raw object.
struct History<'a> {
    raw_object_id: &'a Id,
    /// Each snapshot, with the version that it had. The empty table comes first.
    past: Vec<(Option<SnapshotId>, Option<ParsedBy>)>,
}

impl<'a> History<'a> {
    fn new(raw_object_id: &'a Id) -> Self {
        Self {
            raw_object_id,
            past: vec![(None, None)],
        }
    }

    fn steps(mut self, entries: &[Entry]) -> Vec<TraceStep> {
        entries
            .iter()
            .filter_map(|entry| self.step(entry))
            .collect()
    }

    fn step(&mut self, entry: &Entry) -> Option<TraceStep> {
        match entry {
            Entry::Sent(item) => {
                let version = self.version_in(std::slice::from_ref(item))?;
                Some(step(StepKind::Sent, 0, Some(&version)))
            }
            Entry::CommitTried {
                base,
                items,
                landed,
            } => {
                let own = self.version_in(items);
                let base = self.number(base.as_ref());
                let is_newest = base == self.past.len() as u64 - 1;
                assert_eq!(
                    landed.is_some(),
                    is_newest,
                    "the proof assumes this of a table"
                );
                if landed.is_some() {
                    let now = own.clone().or_else(|| self.newest().1.clone());
                    self.past.push((landed.clone(), now));
                }
                match own {
                    Some(version) => Some(step(StepKind::CommitTried, base, Some(&version))),
                    None => landed
                        .is_some()
                        .then(|| step(StepKind::OthersCommitted, base, None)),
                }
            }
            Entry::Announced {
                raw_object_id,
                snapshot_id,
            } => (raw_object_id == self.raw_object_id).then(|| {
                let number = self.number(Some(snapshot_id));
                let version = usize::try_from(number).ok().and_then(|n| self.past.get(n));
                let version = version.and_then(|(_, version)| version.as_ref());
                step(StepKind::Announced, number, version)
            }),
            Entry::Finished(item) => {
                let version = self.version_in(std::slice::from_ref(item))?;
                let newest = self.past.len() as u64 - 1;
                Some(step(StepKind::Finished, newest, Some(&version)))
            }
        }
    }

    fn version_in(&self, items: &[Item]) -> Option<ParsedBy> {
        let own = items
            .iter()
            .find(|i| i.raw_object_id == *self.raw_object_id);
        own.map(|item| item.version.clone())
    }

    fn newest(&self) -> &(Option<SnapshotId>, Option<ParsedBy>) {
        self.past.last().expect("the empty table is there")
    }

    /// An unknown snapshot gets a number that no snapshot has, which breaks the protocol.
    fn number(&self, snapshot_id: Option<&SnapshotId>) -> u64 {
        let known = self
            .past
            .iter()
            .position(|(id, _)| id.as_ref() == snapshot_id);
        known.map_or(u64::MAX, |number| number as u64)
    }
}

fn step(kind: StepKind, snapshot: u64, version: Option<&ParsedBy>) -> TraceStep {
    TraceStep {
        kind,
        snapshot,
        version: ParserVersion {
            parser_id: version.map_or(String::new(), |v| v.parser_id.to_string()),
            promotion_seq: version.map_or(0, |v| v.promotion_seq),
        },
    }
}

/// The events table and the others, with a note of each commit to the events.
pub struct RecordedTables<T> {
    pub inner: Arc<T>,
    pub journal: Arc<Journal>,
}

#[async_trait]
impl<T: Tables> Tables for RecordedTables<T> {
    async fn commits_after(
        &self,
        table: TableName,
        snapshot_id: Option<&SnapshotId>,
    ) -> Result<PastCommits> {
        self.inner.commits_after(table, snapshot_id).await
    }

    async fn commit(&self, commit: &Commit) -> Result<SnapshotId> {
        let result = self.inner.commit(commit).await;
        if commit.table == TableName::Events {
            let items = commit.items.iter().cloned().map(serde_json::from_value);
            self.journal.write(Entry::CommitTried {
                base: commit.base.clone(),
                items: items.collect::<serde_json::Result<_>>().unwrap(),
                landed: result.as_ref().ok().cloned(),
            });
        }
        result
    }
}

/// What a message in a queue means for the protocol.
#[derive(Clone, Copy)]
pub enum Meaning {
    AsksForCommit,
    Announces,
    Other,
}

pub struct RecordedQueue<Q> {
    pub inner: Arc<Q>,
    pub journal: Arc<Journal>,
    pub meaning: Meaning,
}

impl<Q> RecordedQueue<Q> {
    fn write(&self, body: &str) {
        match self.meaning {
            Meaning::AsksForCommit => self.journal.write(Entry::Sent(item(body))),
            Meaning::Announces => {
                let committed: BatchCommitted = serde_json::from_str(body).unwrap();
                self.journal.write(Entry::Announced {
                    raw_object_id: committed.raw_object_id,
                    snapshot_id: committed.snapshot_id,
                });
            }
            Meaning::Other => {}
        }
    }
}

#[async_trait]
impl<Q: Queue> Queue for RecordedQueue<Q> {
    async fn send(&self, body: &str) -> Result<()> {
        self.inner.send(body).await?;
        self.write(body);
        Ok(())
    }

    async fn send_batch(&self, bodies: &[String]) -> Result<Vec<SendFailure>> {
        let failures = self.inner.send_batch(bodies).await?;
        for (index, body) in bodies.iter().enumerate() {
            if !failures.iter().any(|failure| failure.index == index) {
                self.write(body);
            }
        }
        Ok(failures)
    }
}

/// Notes which messages the queue drops because the event committer is done with them.
pub struct RecordedCommitter<'a> {
    pub inner: &'a dyn Handler,
    pub journal: &'a Journal,
}

#[async_trait]
impl Handler for RecordedCommitter<'_> {
    async fn handle(&self, messages: &[Message]) -> Disposition {
        let disposition = self.inner.handle(messages).await;
        // The queue keeps all messages if one is missing.
        if disposition.lists_each_once(messages) {
            for message in messages {
                if disposition.succeeded.contains(&message.message_id) {
                    self.journal.write(Entry::Finished(item(&message.body)));
                }
            }
        }
        disposition
    }
}

fn item(parsed_batch: &str) -> Item {
    serde_json::from_str(parsed_batch).unwrap()
}
