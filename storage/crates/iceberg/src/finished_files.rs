//! Data files that somebody writes for a table, and somebody else adds to it later. So many can write at the same time, and
//! whoever changes the table has little to do.

use arrow::array::RecordBatch;
use futures::TryStreamExt;
use futures::future::try_join_all;
use parquet::arrow::arrow_reader::ArrowReaderOptions;
use parquet::arrow::async_reader::AsyncFileReader;
use parquet::arrow::{ParquetRecordBatchStreamBuilder, ProjectionMask};
use siem_contracts::identity::sha256;
use siem_contracts::{BlobPath, ErrorKind, FinishedFile, Result};

use crate::data_files::{self, NewFile};
use crate::day::Day;
use crate::errors::permanent;
use crate::files::{OpenFile, TableFiles, gone_meanwhile, parquet_error};
use crate::manifest::DataFile;
use crate::metadata::Metadata;
use crate::rows::one_batch;
use crate::schema::{Schema, TableDefinition};
use crate::store::{PlannedFile, Table, TableStore};

impl TableFiles {
    /// Makes one file for each day. The columns of the rows can have any order. The same rows and name always give the same
    /// files, so nothing is left over from a repetition.
    pub async fn write_rows(
        &self,
        definition: &TableDefinition,
        name: &str,
        rows: Vec<RecordBatch>,
    ) -> Result<Vec<FinishedFile>> {
        let table = Metadata::new(definition, self.location(&definition.name), 0);
        let name = name.to_owned();
        let name = move |data: &[u8]| format!("{name}-{}", sha256(data).as_str());
        let files = data_files::write(table.into(), rows, name).await?;
        try_join_all(files.iter().map(|file| self.save_finished(file))).await
    }

    /// For a file whose name says what is in it. If it is there already, it is this very file.
    pub async fn write_once(&self, path: &BlobPath, data: &[u8]) -> Result<()> {
        match self.blobs.put_new(path, data).await {
            Err(error) if error.kind == ErrorKind::Conflict => Ok(()),
            written => written,
        }
    }

    async fn save_finished(&self, file: &NewFile) -> Result<FinishedFile> {
        let address = &file.description.file_path;
        let path = self.path(address)?;
        // The name has the digest of the data.
        self.write_once(&path, &file.data).await?;
        Ok(FinishedFile {
            path,
            bytes: file.data.len() as u64,
            day: file.description.day().map(Day::beginning).transpose()?,
        })
    }
}

/// A finished file, and what a table notes about it.
#[derive(Debug)]
pub struct DescribedFile(pub(crate) DataFile);

impl DescribedFile {
    pub fn rows(&self) -> u64 {
        self.0.record_count.unsigned_abs()
    }
}

impl TableStore {
    /// Reads only the end of the file. Returns `permanent` if it does not fit into the table, and `not_found` if there is
    /// none.
    pub async fn describe(&self, table: &Table, file: &FinishedFile) -> Result<DescribedFile> {
        self.files.describe(&table.metadata, file).await
    }
}

/// Reading does not need the table either.
impl TableFiles {
    async fn describe(&self, table: &Metadata, file: &FinishedFile) -> Result<DescribedFile> {
        let address = self.address(&file.path);
        let read = self.open(&address, file.bytes)?.get_metadata(None).await;
        let end = read.map_err(|error| parquet_error(&address, error))?;
        let described = data_files::describe_foreign(table, &address, file.bytes, &end)?;
        // Nobody would find the file again to replace it.
        if file.day.as_ref().map(Day::of).transpose()? != described.day() {
            return Err(permanent(format!(
                "{address} is of another day than it says"
            )));
        }
        Ok(DescribedFile(described))
    }

    /// Returns `not_found` if there is no such file.
    pub async fn look_at(
        &self,
        definition: &TableDefinition,
        file: &FinishedFile,
    ) -> Result<PlannedFile> {
        let table = Metadata::new(definition, self.location(&definition.name), 0);
        let described = self.describe(&table, file).await?;
        Ok(PlannedFile::from(&described.0))
    }

    pub(crate) async fn open_rows(
        &self,
        address: &str,
        bytes: u64,
    ) -> Result<ParquetRecordBatchStreamBuilder<OpenFile>> {
        let open = self.open(address, bytes)?;
        // Some libraries note Arrow types of their own in a file, such as texts with longer offsets.
        let plain = ArrowReaderOptions::new().with_skip_arrow_metadata(true);
        let open = ParquetRecordBatchStreamBuilder::new_with_options(open, plain).await;
        open.map_err(|error| parquet_error(address, error))
    }

    /// Reads some columns of a data file.
    pub async fn read_rows(
        &self,
        file: &PlannedFile,
        columns: &[&str],
    ) -> Result<Vec<RecordBatch>> {
        let read = async {
            let open = self.open_rows(&file.address, file.bytes).await?;
            let wanted = ProjectionMask::columns(open.parquet_schema(), columns.iter().copied());
            let rows = open.with_projection(wanted).build();
            let rows = rows.map_err(|error| parquet_error(&file.address, error))?;
            let rows = rows.try_collect().await;
            rows.map_err(|error| parquet_error(&file.address, error))
        };
        read.await.map_err(gone_meanwhile)
    }

    /// All rows of a data file, with the columns of its table.
    pub async fn all_rows(&self, schema: &Schema, file: &PlannedFile) -> Result<RecordBatch> {
        let columns: Vec<_> = schema.fields.iter().map(|it| it.name.as_str()).collect();
        let batches = self.read_rows(file, &columns).await?;
        let rows = one_batch(schema, batches.into_iter().map(Ok));
        let rows = rows.map_err(|error| permanent(format!("{}: {error}", file.address)))?;
        if rows.num_rows() as u64 != file.rows {
            let (address, found) = (&file.address, rows.num_rows());
            let message = format!("{address} has {found} rows, not {}", file.rows);
            return Err(permanent(message));
        }
        Ok(rows)
    }
}
