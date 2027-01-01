use std::sync::Arc;

use futures::future::try_join_all;
use siem_contracts::Result;
use uuid::Uuid;

use crate::files::TableFiles;
use crate::manifest::{self, DataFile, Entry, ManifestFile, Status, Writing};
use crate::metadata::Metadata;
use crate::store::{Table, metadata_address};

/// Collects all files of a new snapshot. Nobody can see any of them before the catalog names the metadata file.
pub struct SnapshotFiles<'a> {
    table: &'a Table,
    writing: Writing,
    /// Is part of the names of the files, and never used again.
    name: String,
    /// By their addresses.
    files: Vec<(String, Vec<u8>)>,
    /// The manifests of the snapshot, new and old.
    list: Vec<ManifestFile>,
    /// What the manifests had that are written again.
    rewritten: Vec<Entry>,
}

/// A manifest with more files takes too long to write and to read.
const MOST_ENTRIES: usize = 5_000;

impl<'a> SnapshotFiles<'a> {
    pub fn new(table: &'a Table, writing: Writing) -> Self {
        Self {
            table,
            writing,
            name: Uuid::new_v4().to_string(),
            files: Vec::new(),
            list: Vec::new(),
            rewritten: Vec::new(),
        }
    }

    /// The files are there already.
    pub fn add_data(&mut self, new: Vec<DataFile>) -> Result<()> {
        let snapshot_id = Some(self.writing.snapshot_id);
        let entries = new.into_iter().map(|data_file| Entry {
            status: Status::Added,
            snapshot_id,
            sequence_number: None,
            file_sequence_number: None,
            data_file,
        });
        self.add_manifests(entries.collect())
    }

    pub fn keep(&mut self, manifest: ManifestFile) {
        self.list.push(manifest);
    }

    /// Writes the files of a manifest into a new one, together with those of others. The entries of those that leave stay
    /// for once, so that a reader of the snapshot sees what it changed.
    pub fn rewrite(&mut self, entries: &[Entry], leaves: impl Fn(usize) -> bool) {
        let entries = entries.iter().cloned().enumerate();
        let entries = entries.map(|(position, entry)| match leaves(position) {
            true => Entry {
                status: Status::Deleted,
                snapshot_id: Some(self.writing.snapshot_id),
                ..entry
            },
            false => Entry {
                status: Status::Existing,
                ..entry
            },
        });
        self.rewritten.extend(entries);
    }

    /// A reader who wants a day opens only the manifests that have it.
    fn add_manifests(&mut self, mut entries: Vec<Entry>) -> Result<()> {
        entries.sort_by_key(|entry| entry.data_file.day());
        for entries in entries.chunks(MOST_ENTRIES) {
            self.add_manifest(entries)?;
        }
        Ok(())
    }

    fn add_manifest(&mut self, entries: &[Entry]) -> Result<()> {
        let metadata = &self.table.metadata;
        let (location, number) = (&metadata.location, self.list.len());
        let address = format!("{location}/metadata/{}-m{number}.avro", self.name);
        let (schema, spec) = (metadata.schema(), metadata.partition_spec());
        let (listed, file) =
            manifest::write_manifest(address.clone(), self.writing, schema, spec, entries)?;
        self.list.push(listed);
        self.files.push((address, file));
        Ok(())
    }

    /// Adds the list of all manifests so far. Returns its address too.
    pub fn add_list(&mut self) -> Result<(String, Arc<Vec<ManifestFile>>)> {
        let rewritten = std::mem::take(&mut self.rewritten);
        self.add_manifests(rewritten)?;
        let (location, name) = (&self.table.metadata.location, &self.name);
        let snapshot_id = self.writing.snapshot_id;
        let address = format!("{location}/metadata/snap-{snapshot_id}-0-{name}.avro");
        let list = std::mem::take(&mut self.list);
        let file = manifest::write_list(self.writing, self.table.head(), &list)?;
        self.files.push((address.clone(), file));
        Ok((address, Arc::new(list)))
    }

    /// Returns its address.
    pub fn add_metadata(&mut self, metadata: &Metadata) -> Result<String> {
        let version = version_after(&self.table.metadata_location);
        let address = metadata_address(&metadata.location, version);
        self.files.push((address.clone(), metadata.write()?));
        Ok(address)
    }

    pub async fn write_to(self, files: &TableFiles) -> Result<()> {
        let writes = self
            .files
            .iter()
            .map(|(address, data)| files.write(address, data));
        try_join_all(writes).await?;
        Ok(())
    }
}

/// Metadata files start with a number that grows. It is only for people, so a strange name starts again.
fn version_after(metadata_location: &str) -> usize {
    let name = metadata_location.rsplit('/').next();
    let version = name.and_then(|name| name.split('-').next()?.parse::<usize>().ok());
    version.map_or(0, |version| version + 1)
}
