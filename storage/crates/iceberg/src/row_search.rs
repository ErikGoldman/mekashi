use std::collections::BTreeSet;

use arrow::array::{AsArray, BooleanArray, RecordBatch};
use arrow::compute::{concat_batches, filter_record_batch};
use futures::TryStreamExt;
use parquet::arrow::ProjectionMask;
use parquet::arrow::arrow_reader::{ArrowPredicateFn, RowFilter};
use parquet::file::metadata::RowGroupMetaData;
use siem_contracts::{BlobPath, FinishedFile, Result};

use crate::data_files::to_parquet;
use crate::errors::{permanent, retryable};
use crate::files::{TableFiles, gone_meanwhile, parquet_error};
use crate::store::PlannedFile;

/// Rows with one of these texts in a column.
#[derive(Clone, Copy)]
pub struct WantedRows<'a> {
    pub column: &'a str,
    pub texts: &'a BTreeSet<&'a str>,
}

impl TableFiles {
    /// The wanted rows of a data file, with these columns and the one that is searched. Reads only the groups of rows that
    /// can have some. If the table is sorted by that column, these are few.
    pub async fn rows_with(
        &self,
        file: &PlannedFile,
        columns: &[&str],
        wanted: WantedRows<'_>,
    ) -> Result<Vec<RecordBatch>> {
        let read: Result<Vec<RecordBatch>> = async {
            let open = self.open_rows(&file.address, file.bytes).await?;
            let searched = open.parquet_schema().columns().iter();
            let searched = searched.map(|it| it.path().string());
            let searched = searched.into_iter().position(|name| name == wanted.column);
            let searched = searched.ok_or_else(|| {
                permanent(format!("{} has no column {}", file.address, wanted.column))
            })?;
            let groups = open.metadata().row_groups().iter().enumerate();
            let groups = groups.filter(|(_, group)| can_have(group, searched, wanted.texts));
            let groups = groups.map(|(number, _)| number).collect();
            let columns = columns.iter().copied().chain([wanted.column]);
            let columns = ProjectionMask::columns(open.parquet_schema(), columns);
            let rows = open
                .with_row_groups(groups)
                .with_projection(columns)
                .build();
            let rows = rows.map_err(|error| parquet_error(&file.address, error))?;
            let rows: Vec<RecordBatch> = rows
                .try_collect()
                .await
                .map_err(|error| parquet_error(&file.address, error))?;
            rows.iter().map(|rows| only_wanted(rows, wanted)).collect()
        }
        .await;
        read.map_err(gone_meanwhile)
    }

    /// The whole rows of a data file for which the column says yes. Reads the other columns only where there are some.
    pub async fn rows_where(
        &self,
        file: &FinishedFile,
        column: &str,
        mut is_wanted: impl FnMut(&RecordBatch) -> BooleanArray + Send + 'static,
    ) -> Result<Vec<RecordBatch>> {
        let address = self.address(&file.path);
        let open = self.open_rows(&address, file.bytes).await;
        let open = open.map_err(gone_meanwhile)?;
        let column = ProjectionMask::columns(open.parquet_schema(), [column]);
        let is_wanted = ArrowPredicateFn::new(column, move |rows| Ok(is_wanted(&rows)));
        let rows = open.with_row_filter(RowFilter::new(vec![Box::new(is_wanted)]));
        let rows = rows
            .build()
            .map_err(|error| parquet_error(&address, error))?;
        let rows = rows.try_collect().await;
        rows.map_err(|error| gone_meanwhile(parquet_error(&address, error)))
    }

    /// For rows of data files that go into a file outside of any table. The rows must not be none.
    pub async fn write_copies(&self, path: &BlobPath, rows: Vec<RecordBatch>) -> Result<()> {
        let write = move || {
            let rows = concat_batches(rows[0].schema_ref(), &rows);
            to_parquet(&rows.map_err(|error| permanent(error.to_string()))?)
        };
        let written = tokio::task::spawn_blocking(write).await;
        let (data, _) =
            written.map_err(|error| retryable(format!("the writing stopped: {error}")))??;
        self.write_once(path, &data).await
    }
}

/// The bounds of a group can be shortened, but every text is still between them.
fn can_have(group: &RowGroupMetaData, column: usize, texts: &BTreeSet<&str>) -> bool {
    let bounds = group.column(column).statistics();
    let bounds = bounds.and_then(|it| it.min_bytes_opt().zip(it.max_bytes_opt()));
    let Some((lowest, highest)) = bounds else {
        return true;
    };
    let mut texts = texts.iter().map(|text| text.as_bytes());
    texts.any(|text| (lowest..=highest).contains(&text))
}

fn only_wanted(rows: &RecordBatch, wanted: WantedRows<'_>) -> Result<RecordBatch> {
    let texts = rows.column_by_name(wanted.column);
    let texts = texts.and_then(|texts| texts.as_string_opt::<i32>());
    let texts = texts.ok_or_else(|| permanent(format!("{} has no texts", wanted.column)))?;
    let is_wanted = texts
        .iter()
        .map(|text| Some(text.is_some_and(|text| wanted.texts.contains(text))));
    filter_record_batch(rows, &is_wanted.collect::<BooleanArray>())
        .map_err(|error| permanent(error.to_string()))
}
