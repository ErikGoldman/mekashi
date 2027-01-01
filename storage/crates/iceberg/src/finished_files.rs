//! Data files that somebody writes for a table, and somebody else adds to it later. So many can write at the same time, and
//! whoever changes the table has little to do.

use arrow::array::RecordBatch;
use futures::future::try_join_all;
use parquet::arrow::async_reader::AsyncFileReader;
use siem_contracts::identity::sha256;
use siem_contracts::{ErrorKind, FinishedFile, Result};

use crate::data_files::{self, NewFile};
use crate::files::{TableFiles, parquet_error};
use crate::manifest::DataFile;
use crate::metadata::Metadata;
use crate::schema::TableDefinition;
use crate::store::{Table, TableStore};

impl TableFiles {
    /// Makes one file for each day. The columns of the rows can have any order. The same rows and name always give the same
    /// files, so nothing is left over from a repetition.
    pub async fn write_rows(
        &self,
        definition: &TableDefinition,
        name: &str,
        rows: RecordBatch,
    ) -> Result<Vec<FinishedFile>> {
        let table = Metadata::new(definition, self.location(definition.name), 0);
        let name = name.to_owned();
        let name = move |data: &[u8]| format!("{name}-{}", sha256(data).as_str());
        let files = data_files::write(table.into(), vec![rows], name).await?;
        try_join_all(files.iter().map(|file| self.save_finished(file))).await
    }

    async fn save_finished(&self, file: &NewFile) -> Result<FinishedFile> {
        let address = &file.description.file_path;
        match self.write(address, &file.data).await {
            // The name has the digest of the data, so it is this very file.
            Err(error) if error.kind == ErrorKind::Conflict => {}
            written => written?,
        }
        Ok(FinishedFile {
            path: self.path(address)?,
            bytes: file.data.len() as u64,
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
        let address = self.files.address(&file.path);
        let read = self
            .files
            .open(&address, file.bytes)?
            .get_metadata(None)
            .await;
        let end = read.map_err(|error| parquet_error(&address, error))?;
        let described = data_files::describe_foreign(&table.metadata, &address, file.bytes, &end)?;
        Ok(DescribedFile(described))
    }
}
