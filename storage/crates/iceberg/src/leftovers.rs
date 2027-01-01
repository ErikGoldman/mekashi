use std::collections::{BTreeSet, HashSet};

use futures::future::try_join_all;
use siem_contracts::{BlobPath, Result};

use crate::data_files::day_in_folder;
use crate::day::{Day, Days};
use crate::manifest::ManifestFile;
use crate::store::{Table, TableStore};

/// What a table names in any of the snapshots that it lists.
pub struct NamedFiles {
    table: Table,
    /// The addresses of all files that are not data files.
    metadata_files: HashSet<String>,
    manifests: Vec<ManifestFile>,
}

enum Place {
    Metadata,
    Data(Option<Day>),
}

impl TableStore {
    /// None if the table has no snapshot. Then nobody can tell what it is missing.
    pub async fn named_files(&self, table: Table) -> Result<Option<NamedFiles>> {
        if table.head().is_none() {
            return Ok(None);
        }
        let older = table.metadata.metadata_log.iter();
        let mut metadata_files: HashSet<String> =
            older.map(|it| it.metadata_file.clone()).collect();
        metadata_files.insert(table.metadata_location.clone());
        let mut manifests = Vec::new();
        for snapshot in table.snapshots() {
            let list = &snapshot.manifest_list;
            for listed in self.read_list(list).await? {
                // Most are also in the list before it.
                if metadata_files.insert(listed.manifest_path.clone()) {
                    manifests.push(listed);
                }
            }
            metadata_files.insert(list.clone());
        }
        Ok(Some(NamedFiles {
            table,
            metadata_files,
            manifests,
        }))
    }

    /// Those of these files that the table does not name. Files in a folder that this library does not know are not among
    /// them. Somebody can be about to add such a file.
    pub async fn leftovers(
        &self,
        named: &NamedFiles,
        files: Vec<BlobPath>,
    ) -> Result<Vec<BlobPath>> {
        let files = files.into_iter().filter_map(|file| {
            let place = place(&named.table, &self.files.address(&file))?;
            Some((file, place))
        });
        let files: Vec<(BlobPath, Place)> = files.collect();
        let days = files.iter().filter_map(|(_, place)| match place {
            Place::Data(day) => Some(*day),
            Place::Metadata => None,
        });
        let data_files = self.data_files_of(named, &days.collect()).await?;
        let leftovers = files.into_iter().filter(|(file, place)| {
            let address = self.files.address(file);
            match place {
                Place::Metadata => !named.metadata_files.contains(&address),
                Place::Data(_) => !data_files.contains(&address),
            }
        });
        Ok(leftovers.map(|(file, _)| file).collect())
    }

    async fn data_files_of(
        &self,
        named: &NamedFiles,
        days: &BTreeSet<Option<Day>>,
    ) -> Result<HashSet<String>> {
        let days: Vec<Days> = days.iter().copied().map(Days::only).collect();
        let manifests = named.manifests.iter();
        let manifests = manifests.filter(|it| days.iter().any(|days| it.may_have(days)));
        let entries = try_join_all(manifests.map(|manifest| self.entries(manifest))).await?;
        let files = entries.iter().flat_map(|entries| entries.iter());
        Ok(files.map(|it| it.data_file.file_path.clone()).collect())
    }
}

fn place(table: &Table, address: &str) -> Option<Place> {
    let inside = address.strip_prefix(&table.metadata.location)?;
    if inside.starts_with("/metadata/") {
        return Some(Place::Metadata);
    }
    day_in_folder(&table.metadata, address).map(Place::Data)
}
