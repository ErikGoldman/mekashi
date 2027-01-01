//! Puts files in the place of others: many small ones become one, with the very same rows. Somebody chooses them, somebody
//! else writes the new file, and only the swap at the end changes the table. So many merges can be written at once.

use std::collections::{BTreeMap, HashMap, HashSet};

use siem_contracts::decisions::{MergeCandidate, MergeDecision, MergeFacts};
use siem_contracts::{ErrorKind, Result};

use crate::commit::{Edit, Leaving};
use crate::day::Day;
use crate::errors::{permanent, retryable};
use crate::finished_files::DescribedFile;
use crate::store::{PlannedFile, Table, TableStore, no_answer, to_u32};

/// How often a swap tries to get in between the changes of others.
const MOST_TRIES: usize = 10;
/// So that the names of the files of one merge fit into a message.
const MOST_FILES: usize = 500;

#[derive(Clone, Copy, Debug)]
pub struct MergeLimits {
    /// Only smaller files are merged.
    pub small_bytes: u64,
    /// Of all files of one merge. Their rows are in memory at once.
    pub most_bytes: u64,
    pub least_files: u32,
}

/// Files that take the place of others. Each of the two lists can be empty.
#[derive(Debug)]
pub struct FileSwap {
    /// The new ones must have as many rows as the old ones.
    pub keeps_rows: bool,
    pub replaced: Vec<OldFile>,
    pub added: Vec<DescribedFile>,
}

/// A file that leaves the table. It is found only if the day is right.
#[derive(Clone, Debug)]
pub struct OldFile {
    pub address: String,
    pub day: Option<Day>,
}

/// What became of a [`FileSwap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Swapped {
    Done,
    /// Somebody else took one of the old files out of the table meanwhile, or the new ones are there already.
    TooLate,
    /// Rows would be lost or there twice.
    OtherRows,
}

impl TableStore {
    /// Groups of small files of one partition, each of which should become one file. No file is in two of them.
    pub async fn choose_merges(
        &self,
        mut files: Vec<PlannedFile>,
        limits: MergeLimits,
    ) -> Result<Vec<Vec<PlannedFile>>> {
        files.retain(|file| file.bytes < limits.small_bytes);
        files.sort_by_key(|file| (file.day, file.bytes));
        let mut merges = Vec::new();
        let mut rest = &files[..];
        while !rest.is_empty() {
            let some = &rest[..rest.len().min(MOST_FILES)];
            let chosen = self.choose_merge(some, limits).await?;
            rest = &rest[chosen.as_ref().map_or(some.len(), |range| range.end)..];
            merges.extend(chosen.map(|range| some[range].to_vec()));
        }
        Ok(merges)
    }

    /// The proved program `merge_choice` chooses among the files, of which those of one day are together.
    async fn choose_merge(
        &self,
        files: &[PlannedFile],
        limits: MergeLimits,
    ) -> Result<Option<std::ops::Range<usize>>> {
        let mut days: Vec<_> = files.iter().map(|file| file.day).collect();
        days.dedup();
        let candidates = files.iter().map(|file| MergeCandidate {
            partition: to_u32(days.partition_point(|day| *day < file.day)),
            bytes: file.bytes,
        });
        let facts = MergeFacts {
            small_bytes: limits.small_bytes,
            most_bytes: limits.most_bytes,
            least_files: limits.least_files,
            files: candidates.collect(),
        };
        let chosen = self.programs.merge.ask(&facts).await.map_err(no_answer)?;
        let MergeDecision { start, count } = chosen;
        let (start, end) = (start as usize, start as usize + count as usize);
        if end > files.len() {
            return Err(retryable("the choice was about other files"));
        }
        Ok((count > 0).then_some(start..end))
    }

    /// Does all of them in one commit, which is the same as one after the other. Leaves out those that cannot happen any
    /// more, and says so.
    ///
    /// The table lists at most `most_snapshots` afterwards, if that is given.
    pub async fn swap_files(
        &self,
        name: &str,
        swaps: &[FileSwap],
        most_snapshots: Option<usize>,
    ) -> Result<Vec<Swapped>> {
        for _ in 0..MOST_TRIES {
            let table = self.find(name).await?;
            let table = table.ok_or_else(|| permanent(format!("there is no table {name}")))?;
            let (results, leaving) = self.check_swaps(&table, swaps).await?;
            let happening = swaps.iter().zip(&results);
            let happening = happening.filter(|(_, result)| **result == Swapped::Done);
            let added: Vec<_> = happening
                .flat_map(|(swap, _)| swap.added.iter().map(|file| file.0.clone()))
                .collect();
            if added.is_empty() && leaving.is_empty() {
                return Ok(results);
            }
            let edit = Edit {
                operation: match (added.is_empty(), leaving.is_empty()) {
                    (_, true) => "append",
                    (true, false) => "delete",
                    (false, false) => "replace",
                },
                leaving,
                added,
                notes: BTreeMap::new(),
                forgotten: most_snapshots.and_then(|most| table.snapshot_before_the_newest(most)),
            };
            match self.apply(&table, table.head(), edit).await {
                Ok(_) => return Ok(results),
                // No file ever changes, so the new ones are right as long as the table has all of the old ones.
                Err(error) if error.kind == ErrorKind::Conflict => {}
                Err(error) => return Err(error),
            }
        }
        Err(retryable(format!("{name} changes all the time")))
    }

    /// Which of them can happen together, and where the files are that leave then.
    async fn check_swaps(
        &self,
        table: &Table,
        swaps: &[FileSwap],
    ) -> Result<(Vec<Swapped>, Leaving)> {
        let days = swaps.iter().flat_map(FileSwap::days).collect();
        let manifests = self.open_manifests_of(table, &days).await?;
        let mut present = HashMap::new();
        for manifest in &manifests {
            for (position, entry) in manifest.entries.iter().enumerate() {
                let file = PresentFile {
                    manifest: manifest.position,
                    position,
                    rows: entry.data_file.record_count,
                };
                present.insert(entry.data_file.file_path.as_str(), file);
            }
        }
        let mut leaving = Leaving::default();
        let mut results = Vec::with_capacity(swaps.len());
        let mut added = HashSet::new();
        for swap in swaps {
            let result = swap.check(&present, &added);
            if result == Swapped::Done {
                for old in &swap.replaced {
                    let old = present
                        .remove(old.address.as_str())
                        .expect("it was just checked");
                    leaving.insert(old.manifest, old.position);
                }
                added.extend(swap.added_addresses());
            }
            results.push(result);
        }
        Ok((results, leaving))
    }
}

struct PresentFile {
    manifest: usize,
    position: usize,
    rows: i64,
}

impl FileSwap {
    fn days(&self) -> impl Iterator<Item = Option<Day>> {
        let old = self.replaced.iter().map(|file| file.day);
        old.chain(self.added.iter().map(|file| file.0.day()))
    }

    fn added_addresses(&self) -> impl Iterator<Item = &str> {
        self.added.iter().map(|file| file.0.file_path.as_str())
    }

    /// `added` has the files that come into the table in the same commit.
    fn check(&self, present: &HashMap<&str, PresentFile>, added: &HashSet<&str>) -> Swapped {
        let is_there = |address: &str| present.contains_key(address) || added.contains(address);
        if self.added_addresses().any(is_there) {
            return Swapped::TooLate;
        }
        let old = self
            .replaced
            .iter()
            .map(|it| present.get(it.address.as_str()));
        let Some(old) = old.collect::<Option<Vec<_>>>() else {
            return Swapped::TooLate;
        };
        let old_rows: i64 = old.iter().map(|file| file.rows).sum();
        let new_rows: i64 = self.added.iter().map(|file| file.0.record_count).sum();
        match self.keeps_rows && old_rows != new_rows {
            true => Swapped::OtherRows,
            false => Swapped::Done,
        }
    }
}
