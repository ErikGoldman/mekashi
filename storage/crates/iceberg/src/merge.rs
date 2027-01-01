use std::collections::{BTreeMap, HashSet};

use futures::future::try_join_all;
use siem_contracts::decisions::{MergeCandidate, MergeDecision, MergeFacts};
use siem_contracts::{ErrorKind, InterfaceError, Result};

use crate::commit::{Edit, Leaving};
use crate::day::Days;
use crate::errors::permanent;
use crate::store::{PlannedFile, Table, TableStore, no_answer, to_u32};

/// How often a merge tries to get in between the changes of others.
const MOST_SWAPS: usize = 10;

#[derive(Clone, Copy, Debug)]
pub struct MergeLimits {
    /// Only smaller files are merged.
    pub small_bytes: u64,
    /// Of all files of one merge. Their rows are in memory at once.
    pub most_bytes: u64,
    pub least_files: u32,
}

struct Candidate {
    file: PlannedFile,
    manifest: usize,
    position: usize,
}

impl TableStore {
    /// Makes one file of many small ones in one partition, with the very same rows. Returns how many it replaced. That is
    /// 0 if there are too few, or if somebody else took one of them out of the table meanwhile.
    pub async fn merge_small_files(&self, table: &Table, limits: MergeLimits) -> Result<usize> {
        let chosen = self.small_neighbours(table, limits).await?;
        if chosen.is_empty() {
            return Ok(0);
        }
        let rows = try_join_all(chosen.iter().map(|file| self.all_rows(table, file))).await?;
        let merged = self.save_rows(table, rows).await?;
        let mut table = table.clone();
        for _ in 0..MOST_SWAPS {
            let Some(leaving) = self.positions_of(&table, &chosen).await? else {
                return Ok(0);
            };
            let edit = Edit {
                leaving,
                added: merged.clone(),
                operation: "replace",
                notes: BTreeMap::new(),
                forgotten: None,
            };
            match self.apply(&table, table.head(), edit).await {
                Ok(_) => return Ok(chosen.len()),
                Err(error) if error.kind == ErrorKind::Conflict => {}
                Err(error) => return Err(error),
            }
            // No file ever changes, so the merged one is right as long as the table has all of the others.
            table = self.find(&table.name).await?.ok_or_else(|| gone(&table))?;
        }
        Ok(0)
    }

    /// None if the table does not have all of them.
    async fn positions_of(&self, table: &Table, files: &[PlannedFile]) -> Result<Option<Leaving>> {
        let wanted: HashSet<&str> = files.iter().map(|file| file.address.as_str()).collect();
        let mut leaving = Leaving::default();
        let mut found = 0;
        for candidate in self.candidates(table).await? {
            if wanted.contains(candidate.file.address.as_str()) {
                leaving.insert(candidate.manifest, candidate.position);
                found += 1;
            }
        }
        Ok((found == files.len()).then_some(leaving))
    }

    /// The proved program `merge_choice` chooses among the files.
    async fn small_neighbours(
        &self,
        table: &Table,
        limits: MergeLimits,
    ) -> Result<Vec<PlannedFile>> {
        let mut candidates = self.candidates(table).await?;
        candidates.sort_by_key(|it| (it.file.day, it.file.bytes));
        let mut days: Vec<_> = candidates.iter().map(|it| it.file.day).collect();
        days.dedup();
        let files = candidates.iter().map(|it| MergeCandidate {
            partition: to_u32(days.partition_point(|day| *day < it.file.day)),
            bytes: it.file.bytes,
        });
        let facts = MergeFacts {
            small_bytes: limits.small_bytes,
            most_bytes: limits.most_bytes,
            least_files: limits.least_files,
            files: files.collect(),
        };
        let chosen = self.programs.merge.ask(&facts).await.map_err(no_answer)?;
        let MergeDecision { start, count } = chosen;
        let chosen = candidates.into_iter().skip(start as usize);
        Ok(chosen.take(count as usize).map(|it| it.file).collect())
    }

    /// All files of the table.
    async fn candidates(&self, table: &Table) -> Result<Vec<Candidate>> {
        let manifests = self.open_manifests(table, &Days::All).await?;
        let files = manifests.iter().flat_map(|manifest| {
            let entries = manifest.entries.iter().enumerate();
            entries.map(|(position, entry)| Candidate {
                file: PlannedFile::from(&entry.data_file),
                manifest: manifest.position,
                position,
            })
        });
        Ok(files.collect())
    }
}

fn gone(table: &Table) -> InterfaceError {
    permanent(format!("the table {} is gone", table.name))
}
