use std::collections::BTreeMap;

use futures::future::try_join_all;
use siem_contracts::decisions::{MergeCandidate, MergeDecision, MergeFacts};
use siem_contracts::{ErrorKind, Result};

use crate::commit::{Edit, Leaving};
use crate::day::Days;
use crate::store::{PlannedFile, Table, TableStore, no_answer, to_u32};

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
    /// 0 if there are too few, or if somebody else changed the table meanwhile.
    pub async fn merge_small_files(&self, table: &Table, limits: MergeLimits) -> Result<usize> {
        let chosen = self.small_neighbours(table, limits).await?;
        if chosen.is_empty() {
            return Ok(0);
        }
        let added = try_join_all(chosen.iter().map(|it| self.all_rows(table, &it.file))).await?;
        let mut leaving = Leaving::default();
        for file in &chosen {
            leaving.insert(file.manifest, file.position);
        }
        let edit = Edit {
            leaving,
            added,
            operation: "replace",
            notes: BTreeMap::new(),
        };
        match self.apply(table, table.head(), edit).await {
            Ok(_) => Ok(chosen.len()),
            Err(error) if error.kind == ErrorKind::Conflict => Ok(0),
            Err(error) => Err(error),
        }
    }

    /// The proved program `merge_choice` chooses among the files.
    async fn small_neighbours(&self, table: &Table, limits: MergeLimits) -> Result<Vec<Candidate>> {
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
        Ok(chosen.take(count as usize).collect())
    }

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
