//! Parquet files that wait for Storage. `contracts/PARSERS.md` lists the columns.

use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, AsArray, Int64Array, ListArray, RecordBatch, StringArray, StructArray,
    TimestampMillisecondArray,
};
use arrow::buffer::OffsetBuffer;
use arrow::datatypes::{DataType, Field, Fields, Int64Type, TimestampMillisecondType};
use bytes::Bytes;
use parquet::arrow::ArrowWriter;
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use siem_contracts::{Entity, Event, ParseFailure, Timestamp};

#[derive(Debug, thiserror::Error)]
pub enum StagedFileError {
    #[error(transparent)]
    Parquet(#[from] parquet::errors::ParquetError),
    #[error(transparent)]
    Arrow(#[from] arrow::error::ArrowError),
    #[error("a row does not match its contract: {0}")]
    InvalidRow(#[from] serde_json::Error),
}

pub fn write_events(events: &[Event]) -> Result<Vec<u8>, StagedFileError> {
    write(vec![
        (
            "schema_version",
            integers(events, |event| *event.schema_version),
        ),
        ("trace_id", texts(events, |event| event.trace_id.as_str())),
        ("event_id", texts(events, |event| event.event_id.as_str())),
        ("record_id", texts(events, |event| event.record_id.as_str())),
        ("position", integers(events, |event| to_i64(event.position))),
        (
            "raw_object_id",
            texts(events, |event| event.raw_object_id.as_str()),
        ),
        ("source_id", texts(events, |event| event.source_id.as_str())),
        ("parser_id", texts(events, |event| event.parser_id.as_str())),
        (
            "promotion_seq",
            integers(events, |event| to_i64(event.promotion_seq)),
        ),
        ("event_time", times(events, |event| &event.event_time)),
        ("received_at", times(events, |event| &event.received_at)),
        ("ocsf", texts(events, |event| to_json(&event.ocsf))),
        ("entities", entity_lists(events, |event| &event.entities)),
        (
            "indexed_values",
            entity_lists(events, |event| &event.indexed_values),
        ),
        ("unmapped", texts(events, |event| to_json(&event.unmapped))),
    ])
}

pub fn write_failures(failures: &[ParseFailure]) -> Result<Vec<u8>, StagedFileError> {
    write(vec![
        (
            "schema_version",
            integers(failures, |failure| *failure.schema_version),
        ),
        (
            "trace_id",
            texts(failures, |failure| failure.trace_id.as_str()),
        ),
        (
            "raw_object_id",
            texts(failures, |failure| failure.raw_object_id.as_str()),
        ),
        (
            "record_index",
            integers(failures, |failure| to_i64(failure.record_index)),
        ),
        (
            "record_id",
            texts(failures, |failure| failure.record_id.as_str()),
        ),
        (
            "source_id",
            texts(failures, |failure| failure.source_id.as_str()),
        ),
        (
            "parser_id",
            texts(failures, |failure| failure.parser_id.as_str()),
        ),
        (
            "fingerprint",
            texts(failures, |failure| failure.fingerprint.as_str()),
        ),
        ("error", texts(failures, |failure| failure.error.as_str())),
        (
            "machine",
            texts(failures, |failure| failure.machine.as_str()),
        ),
        (
            "state",
            texts(failures, |failure| failure.state.to_string()),
        ),
    ])
}

/// Reads back what [`write_events`] wrote, for tests and for people who look into the pipeline.
pub fn read_events(file: Vec<u8>) -> Result<Vec<Event>, StagedFileError> {
    read(file)
}

pub fn read_failures(file: Vec<u8>) -> Result<Vec<ParseFailure>, StagedFileError> {
    read(file)
}

fn write(columns: Vec<(&str, ArrayRef)>) -> Result<Vec<u8>, StagedFileError> {
    let has_nulls = false;
    let columns = columns
        .into_iter()
        .map(|(name, column)| (name, column, has_nulls));
    let batch = RecordBatch::try_from_iter_with_nullable(columns)?;
    let settings = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .build();
    let mut file = Vec::new();
    let mut writer = ArrowWriter::try_new(&mut file, batch.schema(), Some(settings))?;
    writer.write(&batch)?;
    writer.close()?;
    Ok(file)
}

fn integers<R>(rows: &[R], value: impl Fn(&R) -> i64) -> ArrayRef {
    Arc::new(Int64Array::from_iter_values(rows.iter().map(value)))
}

fn texts<'a, R, T: AsRef<str>>(rows: &'a [R], value: impl Fn(&'a R) -> T) -> ArrayRef {
    Arc::new(StringArray::from_iter_values(rows.iter().map(value)))
}

fn times<R>(rows: &[R], value: impl Fn(&R) -> &Timestamp) -> ArrayRef {
    let unix_ms = |row| {
        let time = value(row).unix_ms();
        time.expect("a clock or the runtime made it from a real time")
    };
    let times = TimestampMillisecondArray::from_iter_values(rows.iter().map(unix_ms));
    Arc::new(times.with_timezone("UTC"))
}

fn entity_lists(events: &[Event], list: impl Fn(&Event) -> &Vec<Entity>) -> ArrayRef {
    let entities: Vec<&Entity> = events.iter().flat_map(&list).collect();
    let types = StringArray::from_iter_values(entities.iter().map(|entity| entity.type_.as_str()));
    let values = StringArray::from_iter_values(entities.iter().map(|entity| entity.value.as_str()));
    let fields = Fields::from(vec![
        Field::new("type", DataType::Utf8, false),
        Field::new("value", DataType::Utf8, false),
    ]);
    let item = Field::new("item", DataType::Struct(fields.clone()), false);
    Arc::new(ListArray::new(
        Arc::new(item),
        OffsetBuffer::from_lengths(events.iter().map(|event| list(event).len())),
        Arc::new(StructArray::new(
            fields,
            vec![Arc::new(types), Arc::new(values)],
            None,
        )),
        None,
    ))
}

fn to_i64(number: u64) -> i64 {
    i64::try_from(number).expect("counters stay far below 2^63")
}

fn to_json(value: &impl serde::Serialize) -> String {
    serde_json::to_string(value).expect("contract records are valid JSON")
}

fn read<T: DeserializeOwned>(file: Vec<u8>) -> Result<Vec<T>, StagedFileError> {
    let mut rows = Vec::new();
    for batch in ParquetRecordBatchReaderBuilder::try_new(Bytes::from(file))?.build()? {
        let batch = batch?;
        for row in 0..batch.num_rows() {
            let mut fields = serde_json::Map::new();
            for (field, column) in batch.schema().fields().iter().zip(batch.columns()) {
                fields.insert(field.name().clone(), cell(field.name(), column, row)?);
            }
            rows.push(serde_json::from_value(Value::Object(fields))?);
        }
    }
    Ok(rows)
}

fn cell(name: &str, column: &ArrayRef, row: usize) -> Result<Value, StagedFileError> {
    Ok(match column.data_type() {
        DataType::Int64 => json!(column.as_primitive::<Int64Type>().value(row)),
        DataType::Timestamp(..) => {
            let unix_ms = column.as_primitive::<TimestampMillisecondType>().value(row);
            json!(Timestamp::from_unix_ms(unix_ms).ok())
        }
        DataType::List(_) => {
            let entities = column.as_list::<i32>().value(row);
            let entities = entities.as_struct();
            let types = entities.column(0).as_string::<i32>();
            let values = entities.column(1).as_string::<i32>();
            (0..entities.len())
                .map(|index| json!({"type": types.value(index), "value": values.value(index)}))
                .collect()
        }
        _ => {
            let text = column.as_string::<i32>().value(row);
            match name {
                "ocsf" | "unmapped" => serde_json::from_str(text)?,
                _ => json!(text),
            }
        }
    })
}
