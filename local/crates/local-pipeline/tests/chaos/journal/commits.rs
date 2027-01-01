//! What happened between Storage, its queue and the events table. V20 checks it.

use std::collections::BTreeSet;
use std::sync::Mutex;

use serde::Deserialize;
use siem_contracts::decisions::{
    DecisionProgram, ParserVersion, StepKind, TraceFacts, TraceStep, TraceVerdict,
};
use siem_contracts::table_parts::PartNumber;
use siem_contracts::testing::UnverifiedCommitTrace;
use siem_contracts::{BatchCommitted, Id, SnapshotId};
use storage::Commit;

#[derive(Default)]
pub struct CommitJournal {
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

impl CommitJournal {
    pub fn asked_for(&self, parsed_batch: &str) {
        self.write(Entry::Sent(item(parsed_batch)));
    }

    pub fn finished(&self, parsed_batch: &str) {
        self.write(Entry::Finished(item(parsed_batch)));
    }

    pub fn announced(&self, batch_committed: &str) {
        let committed: BatchCommitted = serde_json::from_str(batch_committed).unwrap();
        self.write(Entry::Announced {
            raw_object_id: committed.raw_object_id,
            snapshot_id: committed.snapshot_id,
        });
    }

    pub fn tried(&self, commit: &Commit, landed: Option<SnapshotId>) {
        let items = commit.items.iter().cloned().map(serde_json::from_value);
        self.write(Entry::CommitTried {
            base: commit.base.clone(),
            items: items.collect::<serde_json::Result<_>>().unwrap(),
            landed,
        });
    }

    /// To everybody else this is a commit without anything in it: the same rows are in other files.
    pub fn swapped_files(&self, base: Option<SnapshotId>, landed: Option<SnapshotId>) {
        self.write(Entry::CommitTried {
            base,
            items: Vec::new(),
            landed,
        });
    }

    fn write(&self, entry: Entry) {
        self.entries.lock().unwrap().push(entry);
    }

    /// Panics unless every raw object went through the protocol, and no message was left. Returns all of them.
    pub async fn check(&self) -> BTreeSet<Id> {
        let entries = self.entries.lock().unwrap().clone();
        let raw_object_ids: BTreeSet<&Id> = entries.iter().filter_map(Entry::asks_for).collect();
        for raw_object_id in &raw_object_ids {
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
        raw_object_ids.into_iter().cloned().collect()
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

/// Of a [`ParsedBatch`](siem_contracts::ParsedBatch) or a [`BatchCommitted`].
pub fn part_of(message: &str) -> PartNumber {
    #[derive(Deserialize)]
    struct Placed {
        table_part: PartNumber,
    }
    let placed: Placed = serde_json::from_str(message).unwrap();
    placed.table_part
}

fn item(parsed_batch: &str) -> Item {
    serde_json::from_str(parsed_batch).unwrap()
}
