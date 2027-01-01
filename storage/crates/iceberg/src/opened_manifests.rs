use std::collections::HashMap;
use std::sync::Arc;

use crate::manifest::Entry;

/// Each file takes a few kilobytes of memory. A table can have many millions of files.
const MOST_FILES: usize = 100_000;

/// The manifests that were used last, by their addresses. None of them ever changes.
#[derive(Default)]
pub(crate) struct OpenedManifests {
    by_address: HashMap<String, Opened>,
    /// In all of them.
    files: usize,
    /// Counts the uses.
    uses: u64,
}

struct Opened {
    entries: Arc<Vec<Entry>>,
    last_use: u64,
}

impl OpenedManifests {
    pub fn get(&mut self, address: &str) -> Option<Arc<Vec<Entry>>> {
        self.uses += 1;
        let opened = self.by_address.get_mut(address)?;
        opened.last_use = self.uses;
        Some(opened.entries.clone())
    }

    pub fn add(&mut self, address: &str, entries: &Arc<Vec<Entry>>) {
        self.uses += 1;
        let opened = Opened {
            entries: entries.clone(),
            last_use: self.uses,
        };
        self.files += entries.len();
        if let Some(same) = self.by_address.insert(address.to_owned(), opened) {
            self.files -= same.entries.len();
        }
        while self.files > MOST_FILES {
            self.forget_the_oldest();
        }
    }

    fn forget_the_oldest(&mut self) {
        let oldest = self.by_address.iter().min_by_key(|(_, it)| it.last_use);
        let oldest = oldest.map(|(address, _)| address.clone());
        let forgotten = oldest.and_then(|address| self.by_address.remove(&address));
        self.files -= forgotten.map_or(self.files, |it| it.entries.len());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::{DataFile, Status};

    fn manifest(files: usize) -> Arc<Vec<Entry>> {
        let data_file = DataFile {
            content: 0,
            file_path: String::new(),
            file_format: String::new(),
            partition: std::collections::BTreeMap::new(),
            record_count: 1,
            file_size_in_bytes: 1,
            column_sizes: None,
            value_counts: None,
            null_value_counts: None,
            nan_value_counts: None,
            lower_bounds: None,
            upper_bounds: None,
            key_metadata: None,
            split_offsets: None,
            equality_ids: None,
            sort_order_id: None,
        };
        let entry = Entry {
            status: Status::Added,
            snapshot_id: None,
            sequence_number: None,
            file_sequence_number: None,
            data_file,
        };
        Arc::new(vec![entry; files])
    }

    #[test]
    fn the_least_used_is_forgotten_when_there_are_too_many() {
        let mut opened = OpenedManifests::default();
        let third = manifest(MOST_FILES / 3);
        for address in ["a", "b", "c"] {
            opened.add(address, &third);
        }
        // The same one again takes no more room.
        opened.add("c", &third);
        assert!(opened.get("a").is_some());
        opened.add("d", &third);
        assert!(opened.get("b").is_none());
        for address in ["a", "c", "d"] {
            assert!(opened.get(address).is_some(), "{address}");
        }
        opened.add("too large", &manifest(MOST_FILES + 1));
        assert!(opened.by_address.is_empty());
        assert_eq!(opened.files, 0);
    }
}
