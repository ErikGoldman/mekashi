use std::sync::Arc;

use arrow::array::RecordBatch;
use iceberg_tables::TableFiles;
use siem_contracts::interfaces::Clock;
use siem_contracts::table_parts::TablePart;
use siem_contracts::{FinishedFile, Result};

use crate::definition;

/// Writes rows into files that a committer adds to a table as they are. Many can write at once, because nobody looks at the
/// table.
#[derive(Clone)]
pub struct RowWriter {
    pub files: TableFiles,
    pub clock: Arc<dyn Clock>,
}

impl RowWriter {
    /// Makes one file for each day. The columns are those of the table, in any order. The same rows and name give the same
    /// files on the same day, so a repetition rarely leaves something behind. Much later they give new ones, because the
    /// [`LeftoverSweeper`](crate::LeftoverSweeper) can be about to delete the old ones.
    pub async fn write(
        &self,
        table: TablePart,
        name: &str,
        rows: Vec<RecordBatch>,
    ) -> Result<Vec<FinishedFile>> {
        let name = format!("{name}-{}", &self.clock.now()[..10]);
        self.files.write_rows(&definition(table), &name, rows).await
    }
}
