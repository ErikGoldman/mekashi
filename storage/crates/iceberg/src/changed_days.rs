use std::cmp::Reverse;
use std::collections::{BTreeSet, HashSet};

use futures::future::try_join_all;
use siem_contracts::Result;

use crate::day::Day;
use crate::store::{Table, TableStore};

/// Whoever starts anew has to look at all of them. This many take little time and room.
const MOST_AT_ONCE: usize = 100;

/// The manifests of a table that somebody has looked at, by their addresses. None of them ever changes.
#[derive(Default)]
pub struct SeenManifests(HashSet<String>);

impl TableStore {
    /// The days of the files in manifests that are not in `seen`, and then they are. None stands for the files without a day.
    /// If there are many, only those of the newest ones, and the next call has others.
    pub async fn changed_days(
        &self,
        table: &Table,
        seen: &mut SeenManifests,
    ) -> Result<BTreeSet<Option<Day>>> {
        let list = self.list(table).await?;
        let mut unseen: Vec<_> = list
            .iter()
            .filter(|listed| !seen.0.contains(&listed.manifest_path))
            .collect();
        unseen.sort_by_key(|listed| Reverse(listed.sequence_number));
        unseen.truncate(MOST_AT_ONCE);
        let opened = unseen.iter().map(|listed| self.entries(listed));
        let opened = try_join_all(opened).await?;

        let listed: HashSet<&str> = list.iter().map(|it| it.manifest_path.as_str()).collect();
        seen.0.retain(|address| listed.contains(address.as_str()));
        let new = unseen.iter().map(|it| it.manifest_path.clone());
        seen.0.extend(new);
        let entries = opened.iter().flat_map(|entries| entries.iter());
        Ok(entries.map(|entry| entry.data_file.day()).collect())
    }
}
