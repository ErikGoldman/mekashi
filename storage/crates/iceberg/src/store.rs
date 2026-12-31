use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use arrow::array::RecordBatch;
use futures::TryStreamExt;
use futures::future::try_join_all;
use parquet::arrow::arrow_reader::ArrowReaderOptions;
use parquet::arrow::{ParquetRecordBatchStreamBuilder, ProjectionMask};
use siem_contracts::decisions::{
    DecisionProgram, MergeChoice, ProgramFailure, RowSearch, TableChange,
};
use siem_contracts::interfaces::Clock;
use siem_contracts::{ErrorKind, InterfaceError, Result};
use uuid::Uuid;

use crate::catalog::{Catalog, NewTable};
use crate::day::{Day, Days};
use crate::errors::{permanent, retryable};
use crate::files::{TableFiles, parquet_error};
use crate::manifest::{self, DataFile, Entry, ManifestFile};
use crate::metadata::{Metadata, Snapshot};
use crate::rows::one_batch;
use crate::schema::{Schema, TableDefinition};

/// The proved programs that decide.
#[derive(Clone)]
pub struct TablePrograms {
    pub change: Arc<dyn DecisionProgram<TableChange>>,
    pub search: Arc<dyn DecisionProgram<RowSearch>>,
    pub merge: Arc<dyn DecisionProgram<MergeChoice>>,
}

/// Where the tables are.
#[derive(Clone)]
pub struct TablePlace {
    pub catalog: Arc<dyn Catalog>,
    pub files: TableFiles,
}

/// All tables of one catalog.
pub struct TableStore {
    pub(crate) catalog: Arc<dyn Catalog>,
    pub(crate) files: TableFiles,
    pub(crate) programs: TablePrograms,
    clock: Arc<dyn Clock>,
    /// By the names of the tables.
    remembered: Mutex<HashMap<String, Remembered>>,
}

/// What was read of a table. None of these files ever changes, so what is here is true as long as the table has the file.
#[derive(Default)]
struct Remembered {
    metadata: Option<(String, Arc<Metadata>)>,
    /// By their paths.
    manifests: HashMap<String, Arc<Vec<Entry>>>,
    list: Option<(String, Arc<Vec<ManifestFile>>)>,
}

/// A table as it was at one moment.
#[derive(Clone, Debug)]
pub struct Table {
    pub(crate) name: String,
    pub(crate) metadata_location: String,
    pub(crate) metadata: Arc<Metadata>,
}

/// The live files of one manifest.
pub(crate) struct OpenManifest {
    /// In the list of the snapshot.
    pub position: usize,
    pub entries: Arc<Vec<Entry>>,
}

/// One data file of a table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedFile {
    /// Its full address, such as `s3://bucket/tables/…`.
    pub address: String,
    pub bytes: u64,
    pub rows: u64,
    /// None in a table without partitions, and for rows without a time.
    pub day: Option<Day>,
}

impl Table {
    pub fn schema(&self) -> &Schema {
        self.metadata.schema()
    }

    pub fn head(&self) -> Option<i64> {
        self.metadata.head()
    }

    /// Those after `known`, or all, the newest first. Returns `permanent` if the table does not have `known` in its
    /// history.
    pub fn snapshots_after(&self, known: Option<i64>) -> Result<Vec<Arc<Snapshot>>> {
        let snapshots = self.metadata.snapshots.iter();
        let by_id: HashMap<_, _> = snapshots.map(|it| (it.snapshot_id, it)).collect();
        let mut later = Vec::new();
        let mut next = self.head();
        while next != known {
            let snapshot = next.and_then(|id| by_id.get(&id));
            let gone = || {
                permanent(format!(
                    "{}: snapshot {next:?} or {known:?} is gone",
                    self.name
                ))
            };
            let snapshot = snapshot.ok_or_else(gone)?;
            next = snapshot.parent_snapshot_id;
            later.push(Arc::clone(snapshot));
        }
        Ok(later)
    }
}

impl TableStore {
    pub fn new(place: TablePlace, programs: TablePrograms, clock: Arc<dyn Clock>) -> Self {
        Self {
            catalog: place.catalog,
            files: place.files,
            programs,
            clock,
            remembered: Mutex::default(),
        }
    }

    /// The table as it is now, or None if nobody created it.
    pub async fn find(&self, name: &str) -> Result<Option<Table>> {
        let Some(metadata_location) = self.catalog.metadata_location(name).await? else {
            return Ok(None);
        };
        let known = self.with_remembered(name, |known| known.metadata.clone());
        let metadata = match known {
            Some((location, metadata)) if location == metadata_location => metadata,
            _ => {
                let file = self.files.read(&metadata_location).await?;
                let metadata = Arc::new(Metadata::read(&file, &metadata_location)?);
                self.remember_metadata(name, &metadata_location, &metadata);
                metadata
            }
        };
        Ok(Some(Table {
            name: name.to_owned(),
            metadata_location,
            metadata,
        }))
    }

    pub async fn find_or_create(&self, definition: &TableDefinition) -> Result<Table> {
        let name = definition.name;
        if let Some(table) = self.find(name).await? {
            return Ok(table);
        }
        let location = format!("{}tables/siem/{name}", self.files.root);
        let metadata = Metadata::new(definition, location, self.now()?);
        let metadata_location = metadata_address(&metadata.location, 0);
        self.files
            .write(&metadata_location, &metadata.write()?)
            .await?;
        let new = NewTable {
            name,
            location: &metadata.location,
            metadata_location: &metadata_location,
            schema: metadata.schema(),
        };
        match self.catalog.create(&new).await {
            Err(error) if error.kind != ErrorKind::Conflict => return Err(error),
            // If somebody else was faster, their table is the one.
            _ => {}
        }
        let created = self.find(name).await?;
        created.ok_or_else(|| retryable(format!("the new table {name} is not there yet")))
    }

    /// The files with the rows of the table, without opening any of them. Opens only the manifests that can have wanted
    /// days.
    pub async fn files(&self, table: &Table, days: &Days) -> Result<Vec<PlannedFile>> {
        let manifests = self.open_manifests(table, days).await?;
        let files = manifests
            .iter()
            .flat_map(|manifest| manifest.entries.iter());
        let files = files.map(|entry| &entry.data_file).filter(|file| {
            let day = file.day();
            day.is_none_or(|day| days.may_be_within(day, day))
        });
        Ok(files.map(PlannedFile::from).collect())
    }

    /// The manifests of the current snapshot.
    pub(crate) async fn list(&self, table: &Table) -> Result<Arc<Vec<ManifestFile>>> {
        let Some(snapshot) = table.metadata.current_snapshot()? else {
            return Ok(Arc::default());
        };
        let address = &snapshot.manifest_list;
        let known = self.with_remembered(&table.name, |known| known.list.clone());
        if let Some((_, list)) = known.filter(|(known, _)| known == address) {
            return Ok(list);
        }
        let list = manifest::read_list(&self.files.read(address).await?, address)?;
        if list.iter().any(|manifest| !manifest.has_only_data()) {
            let message = "separate deletions are not supported";
            return Err(permanent(format!("{address}: {message}")));
        }
        let list = Arc::new(list);
        self.remember_list(&table.name, address, &list);
        Ok(list)
    }

    pub(crate) async fn open_manifests(
        &self,
        table: &Table,
        days: &Days,
    ) -> Result<Vec<OpenManifest>> {
        let list = self.list(table).await?;
        let wanted = list.iter().enumerate().filter(|(_, it)| it.may_have(days));
        let opened = wanted.map(async |(position, listed)| {
            Ok(OpenManifest {
                position,
                entries: self.entries(table, listed).await?,
            })
        });
        try_join_all(opened).await
    }

    /// The live files of a manifest.
    pub(crate) async fn entries(
        &self,
        table: &Table,
        listed: &ManifestFile,
    ) -> Result<Arc<Vec<Entry>>> {
        let address = &listed.manifest_path;
        let known =
            self.with_remembered(&table.name, |known| known.manifests.get(address).cloned());
        if let Some(entries) = known {
            return Ok(entries);
        }
        let entries = manifest::read_manifest(&self.files.read(address).await?, listed)?;
        if to_u32(entries.len()) != listed.live_files() {
            let (found, listed) = (entries.len(), listed.live_files());
            return Err(permanent(format!(
                "{address} has {found} files, not {listed}"
            )));
        }
        let entries = Arc::new(entries);
        self.with_remembered(&table.name, |known| {
            known.manifests.insert(address.clone(), entries.clone())
        });
        Ok(entries)
    }

    pub(crate) fn remember_metadata(&self, table: &str, location: &str, metadata: &Arc<Metadata>) {
        self.with_remembered(table, |known| {
            known.metadata = Some((location.to_owned(), metadata.clone()));
        });
    }

    /// Forgets the manifests that are not in the list.
    pub(crate) fn remember_list(&self, table: &str, address: &str, list: &Arc<Vec<ManifestFile>>) {
        let listed: HashSet<&str> = list.iter().map(|it| it.manifest_path.as_str()).collect();
        self.with_remembered(table, |known| {
            known
                .manifests
                .retain(|path, _| listed.contains(path.as_str()));
            known.list = Some((address.to_owned(), list.clone()));
        });
    }

    fn with_remembered<T>(&self, table: &str, work: impl FnOnce(&mut Remembered) -> T) -> T {
        let mut remembered = self.remembered.lock().unwrap();
        work(remembered.entry(table.to_owned()).or_default())
    }

    pub(crate) fn now(&self) -> Result<i64> {
        self.clock
            .now()
            .unix_ms()
            .map_err(|error| permanent(error.to_string()))
    }

    /// Reads some columns of a data file.
    pub async fn read(&self, file: &PlannedFile, columns: &[&str]) -> Result<Vec<RecordBatch>> {
        let read = async {
            let open = self.files.open(&file.address, file.bytes)?;
            // Some libraries note Arrow types of their own in a file, such as texts with longer offsets.
            let plain = ArrowReaderOptions::new().with_skip_arrow_metadata(true);
            let open = ParquetRecordBatchStreamBuilder::new_with_options(open, plain).await;
            let open = open.map_err(|error| parquet_error(&file.address, error))?;
            let wanted = ProjectionMask::columns(open.parquet_schema(), columns.iter().copied());
            let rows = open.with_projection(wanted).build();
            let rows = rows.map_err(|error| parquet_error(&file.address, error))?;
            let rows = rows.try_collect().await;
            rows.map_err(|error| parquet_error(&file.address, error))
        };
        read.await
    }

    /// All rows of a data file, with the columns of the table.
    pub(crate) async fn all_rows(&self, table: &Table, file: &PlannedFile) -> Result<RecordBatch> {
        let columns: Vec<_> = table
            .schema()
            .fields
            .iter()
            .map(|it| it.name.as_str())
            .collect();
        let batches = self.read(file, &columns).await?;
        let rows = one_batch(table.schema(), batches.into_iter().map(Ok));
        let rows = rows.map_err(|error| permanent(format!("{}: {error}", file.address)))?;
        if rows.num_rows() as u64 != file.rows {
            let message = format!(
                "{} has {} rows, not {}",
                file.address,
                rows.num_rows(),
                file.rows
            );
            return Err(permanent(message));
        }
        Ok(rows)
    }
}

impl From<&DataFile> for PlannedFile {
    fn from(file: &DataFile) -> Self {
        Self {
            address: file.file_path.clone(),
            bytes: file.file_size_in_bytes.unsigned_abs(),
            rows: file.record_count.unsigned_abs(),
            day: file.day(),
        }
    }
}

/// Such a name is never used twice, so a file that a lost commit left behind is in nobody's way.
pub(crate) fn metadata_address(table: &str, version: usize) -> String {
    format!(
        "{table}/metadata/{version:05}-{}.metadata.json",
        Uuid::new_v4()
    )
}

/// Every call of a program can be repeated.
pub(crate) fn no_answer(failure: ProgramFailure) -> InterfaceError {
    retryable(format!("a program of the tables: {failure}"))
}

pub(crate) fn to_u32(count: usize) -> u32 {
    u32::try_from(count).expect("a table has fewer files")
}
