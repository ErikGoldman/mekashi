//! Writes rows into Parquet files, and says about each file what helps to skip it.
//!
//! Whoever has rows can write the files, at the same time as others and without a look at the table. Only the file itself
//! says what is in it, so whoever adds it to the table reads its end.

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow::array::{AsArray, RecordBatch, UInt32Array};
use arrow::compute::{SortColumn, lexsort_to_indices, take_record_batch};
use arrow::datatypes::TimestampMicrosecondType;
use arrow::error::ArrowError;
use parquet::arrow::{ArrowWriter, parquet_to_arrow_schema};
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::metadata::{ColumnChunkMetaData, ParquetMetaData};
use parquet::file::properties::WriterProperties;
use serde_bytes::ByteBuf;
use siem_contracts::Result;

use crate::day::Day;
use crate::errors::{permanent, retryable};
use crate::manifest::{DataFile, Pair};
use crate::metadata::Metadata;
use crate::rows::one_batch;
use crate::schema::{Primitive, Schema, SchemaField, Type};

/// Each thread of a query keeps one group of rows in memory, so a group must be small.
const ROWS_PER_GROUP: usize = 20_000;
/// Longer texts are shortened in the bounds of a column, as other Iceberg libraries do.
const BOUND_CHARACTERS: usize = 16;

pub struct NewFile {
    pub description: DataFile,
    pub data: Vec<u8>,
}

/// One file for each day. The columns of the rows can have any order. `name` gets the data of a file and says what to call it.
pub async fn write(
    table: Arc<Metadata>,
    rows: Vec<RecordBatch>,
    name: impl Fn(&[u8]) -> String + Send + 'static,
) -> Result<Vec<NewFile>> {
    let write = move || {
        let rows = one_batch(table.schema(), rows.into_iter().map(Ok));
        let rows = rows.map_err(|error| permanent(error.to_string()))?;
        let rows = sorted(&table, rows).map_err(|error| permanent(error.to_string()))?;
        write_days(&table, &rows, name)
    };
    // There can be many rows, and they must not hold up other work on this thread.
    let written = tokio::task::spawn_blocking(write).await;
    written.unwrap_or_else(|error| Err(retryable(format!("the writing stopped: {error}"))))
}

fn sorted(table: &Metadata, rows: RecordBatch) -> std::result::Result<RecordBatch, ArrowError> {
    let order = table.sort_order().fields.iter().map(|sorted| {
        let fields = &table.schema().fields;
        let column = fields.iter().position(|it| it.id == sorted.source_id);
        SortColumn {
            values: rows
                .column(column.expect("the order is of this table"))
                .clone(),
            options: None,
        }
    });
    let order: Vec<SortColumn> = order.collect();
    if order.is_empty() {
        return Ok(rows);
    }
    take_record_batch(&rows, &lexsort_to_indices(&order, None)?)
}

fn write_days(
    table: &Metadata,
    rows: &RecordBatch,
    name: impl Fn(&[u8]) -> String,
) -> Result<Vec<NewFile>> {
    let files = split_by_day(table, rows)?.into_iter().map(|(day, rows)| {
        let (data, metadata) = to_parquet(&rows)?;
        let (folder, name) = (folder_of(table, day), name(&data));
        let address = format!("{}{folder}{name}.parquet", data_folder(table));
        let description = describe(table, address, day, data.len(), &metadata);
        Ok(NewFile { description, data })
    });
    files.collect()
}

fn data_folder(table: &Metadata) -> String {
    format!("{}/data/", table.location)
}

fn folder_of(table: &Metadata, day: Option<Day>) -> String {
    let fields = &table.partition_spec().fields;
    let name = day.map_or_else(|| "null".to_owned(), Day::name);
    fields
        .first()
        .map_or_else(String::new, |field| format!("{}={name}/", field.name))
}

/// The day that the folder of a file stands for. None if it is no folder of data files.
pub fn day_in_folder(table: &Metadata, address: &str) -> Option<Option<Day>> {
    let inside = address.strip_prefix(&data_folder(table))?;
    let (folder, _) = inside.split_at(inside.rfind('/').map_or(0, |end| end + 1));
    if folder == folder_of(table, None) {
        return Some(None);
    }
    let (_, name) = folder.strip_suffix('/')?.split_once('=')?;
    let day = Day::named(name)?;
    (folder == folder_of(table, Some(day))).then_some(Some(day))
}

/// The same as for a file of [`write`], from what the file says at its end. Refuses a file that the table could not have
/// written itself.
pub fn describe_foreign(
    table: &Metadata,
    address: &str,
    bytes: u64,
    file: &ParquetMetaData,
) -> Result<DataFile> {
    let refuse = |why: &str| permanent(format!("{address} does not fit into the table: {why}"));
    if !address.starts_with(&data_folder(table)) {
        return Err(refuse("it is in another folder"));
    }
    let columns = parquet_to_arrow_schema(file.file_metadata().schema_descr(), None);
    let columns = columns.map_err(|error| refuse(&error.to_string()))?;
    if columns.fields != table.schema().arrow().fields {
        return Err(refuse("it has other columns"));
    }
    let day = only_day(table, file).map_err(refuse)?;
    let bytes = usize::try_from(bytes).expect("an address has 64 bits");
    Ok(describe(table, address.to_owned(), day, bytes, file))
}

fn only_day(
    table: &Metadata,
    file: &ParquetMetaData,
) -> std::result::Result<Option<Day>, &'static str> {
    let Some(partition) = table.partition_spec().fields.first() else {
        return Ok(None);
    };
    let columns = Columns { file };
    let schema = table.schema();
    let nulls = columns.null_counts(schema).into_iter();
    let without_day = nulls.filter(|it| it.key == partition.source_id);
    match without_day.map(|it| it.value).sum::<i64>() {
        0 => {}
        rows if rows == file.file_metadata().num_rows() => return Ok(None),
        _ => return Err("a row has no day"),
    }
    let column = schema.fields.iter().find(|it| it.id == partition.source_id);
    let bounds = column.and_then(|column| columns.bounds(column));
    let (first, last) = bounds.ok_or("it does not say of which day it is")?;
    let day = |bound: &Pair<ByteBuf>| {
        let time: [u8; 8] = bound.value.as_slice().try_into().ok()?;
        Some(Day::of_unix_us(i64::from_le_bytes(time)))
    };
    match (day(&first), day(&last)) {
        (Some(first), Some(last)) if first == last => Ok(Some(first)),
        _ => Err("it has more than one day"),
    }
}

fn split_by_day(table: &Metadata, rows: &RecordBatch) -> Result<Vec<(Option<Day>, RecordBatch)>> {
    if rows.num_rows() == 0 {
        return Ok(Vec::new());
    }
    let Some(partition) = table.partition_spec().fields.first() else {
        return Ok(vec![(None, rows.clone())]);
    };
    let fields = &table.schema().fields;
    let column = fields.iter().position(|it| it.id == partition.source_id);
    let times = column
        .and_then(|column| {
            rows.column(column)
                .as_primitive_opt::<TimestampMicrosecondType>()
        })
        .ok_or_else(|| permanent(format!("{} is not of a time", partition.name)))?;
    let mut positions: BTreeMap<Option<Day>, Vec<u32>> = BTreeMap::new();
    for (position, time) in (0..).zip(times) {
        let day = time.map(Day::of_unix_us);
        positions.entry(day).or_default().push(position);
    }
    let days = positions.into_iter().map(|(day, positions)| {
        let rows = take_record_batch(rows, &UInt32Array::from(positions));
        Ok((day, rows.map_err(|error| permanent(error.to_string()))?))
    });
    days.collect()
}

pub(crate) fn to_parquet(rows: &RecordBatch) -> Result<(Vec<u8>, ParquetMetaData)> {
    let settings = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::default()))
        .set_max_row_group_row_count(Some(ROWS_PER_GROUP))
        // Whole logs would make the end of a file long, and every reader loads that. A character has at most four bytes.
        .set_statistics_truncate_length(Some(4 * BOUND_CHARACTERS))
        .build();
    let write = || {
        let mut file = Vec::new();
        let mut writer = ArrowWriter::try_new(&mut file, rows.schema(), Some(settings))?;
        writer.write(rows)?;
        let metadata = writer.close()?;
        Ok((file, metadata))
    };
    write().map_err(|error: parquet::errors::ParquetError| permanent(error.to_string()))
}

fn describe(
    table: &Metadata,
    address: String,
    day: Option<Day>,
    bytes: usize,
    file: &ParquetMetaData,
) -> DataFile {
    let columns = Columns { file };
    let schema = table.schema();
    let fields = &table.partition_spec().fields;
    let bounds = schema
        .fields
        .iter()
        .filter_map(|field| columns.bounds(field));
    let (lower, upper) = bounds.unzip();
    DataFile {
        content: 0,
        file_path: address,
        file_format: "PARQUET".to_owned(),
        partition: fields.iter().map(|it| (it.name.clone(), day)).collect(),
        record_count: file.file_metadata().num_rows(),
        file_size_in_bytes: to_i64(bytes),
        column_sizes: Some(columns.totals(ColumnChunkMetaData::compressed_size)),
        value_counts: Some(columns.totals(ColumnChunkMetaData::num_values)),
        null_value_counts: Some(columns.null_counts(schema)),
        nan_value_counts: None,
        lower_bounds: Some(lower),
        upper_bounds: Some(upper),
        key_metadata: None,
        split_offsets: Some(columns.starts_of_groups()),
        equality_ids: None,
        sort_order_id: None,
    }
}

/// The columns of a finished file, by their Iceberg numbers.
struct Columns<'a> {
    file: &'a ParquetMetaData,
}

impl Columns<'_> {
    fn number(column: &ColumnChunkMetaData) -> i32 {
        column.column_descr().self_type().get_basic_info().id()
    }

    fn all(&self) -> impl Iterator<Item = &ColumnChunkMetaData> {
        self.file
            .row_groups()
            .iter()
            .flat_map(|group| group.columns())
    }

    fn totals(&self, count: fn(&ColumnChunkMetaData) -> i64) -> Vec<Pair<i64>> {
        let mut totals: BTreeMap<i32, i64> = BTreeMap::new();
        for column in self.all() {
            *totals.entry(Self::number(column)).or_default() += count(column);
        }
        let totals = totals.into_iter();
        totals.map(|(key, value)| Pair { key, value }).collect()
    }

    /// Only of columns that are not inside another. A null in a list is not a row without a value.
    fn null_counts(&self, schema: &Schema) -> Vec<Pair<i64>> {
        let nulls = |column: &ColumnChunkMetaData| {
            let nulls = column.statistics().and_then(|known| known.null_count_opt());
            nulls.map_or(0, |nulls| {
                i64::try_from(nulls).expect("a file has fewer rows")
            })
        };
        let mut counts = self.totals(nulls);
        counts.retain(|count| schema.fields.iter().any(|field| field.id == count.key));
        counts
    }

    fn starts_of_groups(&self) -> Vec<i64> {
        let groups = self.file.row_groups().iter();
        let starts = groups.filter_map(|group| group.columns().first());
        starts
            .map(|column| {
                column
                    .dictionary_page_offset()
                    .unwrap_or(column.data_page_offset())
            })
            .collect()
    }

    /// None if a part of the file does not say.
    fn bounds(&self, field: &SchemaField) -> Option<(Pair<ByteBuf>, Pair<ByteBuf>)> {
        let Type::Single(primitive) = field.kind else {
            return None;
        };
        let mut bounds: Option<(Vec<u8>, Vec<u8>)> = None;
        for column in self.all().filter(|column| Self::number(column) == field.id) {
            let known = column.statistics()?;
            if known.null_count_opt() == u64::try_from(column.num_values()).ok() {
                continue;
            }
            let (low, high) = (known.min_bytes_opt()?, known.max_bytes_opt()?);
            bounds = Some(match bounds {
                None => (low.to_vec(), high.to_vec()),
                Some((lowest, highest)) => (
                    primitive.lesser(lowest, low),
                    primitive.greater(highest, high),
                ),
            });
        }
        let (lowest, highest) = bounds?;
        let bound = |value: Vec<u8>| Pair {
            key: field.id,
            value: ByteBuf::from(value),
        };
        match primitive {
            Primitive::String => Some((
                bound(shortened(&lowest)?.into()),
                bound(shortened_upwards(&highest)?.into()),
            )),
            _ => Some((bound(lowest), bound(highest))),
        }
    }
}

impl Primitive {
    /// Parquet and Iceberg both write numbers with the least byte first.
    fn number(self, bytes: &[u8]) -> i64 {
        let mut number = [if bytes.last().is_some_and(|byte| *byte >= 0x80) {
            0xff
        } else {
            0
        }; 8];
        number[..bytes.len()].copy_from_slice(bytes);
        i64::from_le_bytes(number)
    }

    fn is_before(self, one: &[u8], other: &[u8]) -> bool {
        match self {
            Self::String | Self::Boolean => one < other,
            Self::Int | Self::Long | Self::Date | Self::Timestamptz => {
                self.number(one) < self.number(other)
            }
        }
    }

    fn lesser(self, known: Vec<u8>, other: &[u8]) -> Vec<u8> {
        if self.is_before(other, &known) {
            other.to_vec()
        } else {
            known
        }
    }

    fn greater(self, known: Vec<u8>, other: &[u8]) -> Vec<u8> {
        if self.is_before(&known, other) {
            other.to_vec()
        } else {
            known
        }
    }
}

fn shortened(text: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(text).ok()?;
    Some(text.chars().take(BOUND_CHARACTERS).collect())
}

/// Not before the whole text, so its last character becomes the next one. None if there is no such text.
fn shortened_upwards(text: &[u8]) -> Option<String> {
    let whole = std::str::from_utf8(text).ok()?;
    let mut short: Vec<char> = whole.chars().take(BOUND_CHARACTERS).collect();
    if short.len() == whole.chars().count() {
        return Some(whole.to_owned());
    }
    while let Some(last) = short.pop() {
        if let Some(next) = (last..=char::MAX).nth(1) {
            short.push(next);
            return Some(short.into_iter().collect());
        }
    }
    None
}

fn to_i64(number: usize) -> i64 {
    i64::try_from(number).expect("it fits into the memory")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::rows::rows_from_json;
    use crate::schema::{Column, ColumnKind};

    #[test]
    fn a_shortened_bound_is_still_a_bound() {
        for text in [
            "",
            "short",
            "exactly 16 chars",
            "a text that is longer than that",
            "0123456789abcde\u{d7ff}x",
            "0123456789abcde\u{10ffff}x",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            let low = shortened(text.as_bytes()).unwrap();
            let high = shortened_upwards(text.as_bytes()).unwrap();
            assert!(*low <= *text && *text <= *high, "{low} {text} {high}");
            assert!(high.chars().count() <= BOUND_CHARACTERS);
        }
        let no_next = "\u{10ffff}".repeat(17);
        assert_eq!(shortened_upwards(no_next.as_bytes()), None);
    }

    #[test]
    fn a_reader_needs_little_memory() {
        let columns = [
            Column::required("text", ColumnKind::Single(Primitive::String)),
            Column::required("number", ColumnKind::Single(Primitive::Long)),
        ];
        let schema = Schema::new(&columns);
        let rows = (0..2 * ROWS_PER_GROUP + 1).map(|number| {
            let text = format!("{number:06}{}", "x".repeat(10_000));
            json!({ "text": if number % 10_000 == 0 { &text } else { &text[..6] }, "number": number })
        });
        let rows = rows_from_json(&schema, &rows.collect::<Vec<_>>()).unwrap();
        let (_, metadata) = to_parquet(&rows).unwrap();
        let groups = metadata.row_groups().iter();
        assert!(
            groups
                .clone()
                .all(|group| to_i64(ROWS_PER_GROUP) >= group.num_rows())
        );
        let columns = groups.flat_map(|group| group.columns());
        for known in columns.filter_map(|column| column.statistics()) {
            assert!(known.max_bytes_opt().unwrap().len() <= 4 * BOUND_CHARACTERS);
        }

        let columns = Columns { file: &metadata };
        let (lowest, highest) = columns.bounds(&schema.fields[0]).unwrap();
        assert_eq!(&*lowest.value, b"000000xxxxxxxxxx");
        assert_eq!(&*highest.value, b"040000xxxxxxxxxy");
        let (lowest, highest) = columns.bounds(&schema.fields[1]).unwrap();
        assert_eq!(*lowest.value, 0_i64.to_le_bytes());
        assert_eq!(*highest.value, 40_000_i64.to_le_bytes());
    }

    #[test]
    fn numbers_are_compared_as_numbers() {
        for (low, high) in [(-1_i64, 0), (1, 256), (i64::MIN, i64::MAX), (-256, -1)] {
            let (low, high) = (low.to_le_bytes(), high.to_le_bytes());
            assert!(Primitive::Long.is_before(&low, &high));
            assert!(!Primitive::Long.is_before(&high, &low));
        }
        assert!(Primitive::Date.is_before(&(-1_i32).to_le_bytes(), &1_i32.to_le_bytes()));
    }
}
