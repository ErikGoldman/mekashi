use std::io;

use arrow::array::RecordBatch;
use arrow::compute::{cast, concat_batches};
use arrow::error::ArrowError;
use arrow::json::ReaderBuilder;
use bytes::Bytes;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use serde_json::Value;
use siem_contracts::Result;

use crate::errors::permanent;
use crate::schema::Schema;

/// Each object has the columns of the table as its fields. Times are texts.
pub fn rows_from_json(schema: &Schema, rows: &[Value]) -> Result<RecordBatch> {
    let read = || {
        let columns = schema.arrow();
        let mut decoder = ReaderBuilder::new(columns.clone())
            .with_batch_size(rows.len().max(1))
            .build_decoder()?;
        decoder.serialize(rows)?;
        let read = decoder.flush()?;
        Ok(read.unwrap_or_else(|| RecordBatch::new_empty(columns)))
    };
    read().map_err(|error: ArrowError| permanent(error.to_string()))
}

/// The file can have its columns in another order, and times that are less exact.
pub fn rows_from_parquet(schema: &Schema, file: Vec<u8>) -> Result<RecordBatch> {
    let read = || {
        let batches = ParquetRecordBatchReaderBuilder::try_new(Bytes::from(file))
            .and_then(|file| file.build())
            .map_err(io::Error::other)?;
        one_batch(schema, batches)
    };
    read().map_err(|error: ArrowError| permanent(error.to_string()))
}

/// Puts batches together that have the columns of the table, in any order.
pub(crate) fn one_batch(
    schema: &Schema,
    batches: impl IntoIterator<Item = std::result::Result<RecordBatch, ArrowError>>,
) -> std::result::Result<RecordBatch, ArrowError> {
    let columns = schema.arrow();
    let batches = batches.into_iter().map(|batch| {
        let batch = batch?;
        let arrays = columns.fields().iter().map(|field| {
            let missing = || ArrowError::SchemaError(format!("there is no {}", field.name()));
            let column = batch.column_by_name(field.name()).ok_or_else(missing)?;
            cast(column, field.data_type())
        });
        RecordBatch::try_new(
            columns.clone(),
            arrays.collect::<std::result::Result<_, _>>()?,
        )
    });
    concat_batches(
        &columns,
        &batches.collect::<std::result::Result<Vec<_>, _>>()?,
    )
}
