use arrow::array::RecordBatch;
use iceberg_tables::TableFiles;
use siem_contracts::{FinishedFile, Result, TableName};

use crate::definition;

/// Writes rows into files that a committer adds to a table as they are. Many can write at once, because nobody looks at the
/// table.
#[derive(Clone)]
pub struct RowWriter {
    pub files: TableFiles,
}

impl RowWriter {
    /// Makes one file for each day. The columns are those of the table, in any order. The same rows and name always give the
    /// same files, so a repetition leaves nothing behind.
    pub async fn write(
        &self,
        table: TableName,
        name: &str,
        rows: RecordBatch,
    ) -> Result<Vec<FinishedFile>> {
        let rows = vec![rows];
        self.files.write_rows(&definition(table), name, rows).await
    }
}
