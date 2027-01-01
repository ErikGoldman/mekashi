//! The value index says which files of events have a value, such as an address, so that a question about it reads only those.
//!
//! It has a row for each value of each file, sorted by value. So a search reads a few small blocks of each file of the index,
//! and not all of it. The path of a file is long, so only one row has it, the one with an empty value. That row also says
//! that the index has all values of the file.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::Arc;

use arrow::array::{
    Array, ArrayRef, AsArray, Int64Array, RecordBatch, StringArray, TimestampMicrosecondArray,
};
use arrow::datatypes::Int64Type;
use futures::future::try_join_all;
use iceberg_tables::{Day, PlannedFile, TableFiles, WantedRows};
use siem_contracts::identity::sha256;
use siem_contracts::{Entity, ErrorKind, InterfaceError, Result};

use crate::iceberg::path_for_duckdb;

/// No type and no value is empty.
const ABOUT_THE_FILE: &str = "";
const READ_AT_ONCE: usize = 100;
const MICROSECONDS_PER_DAY: i64 = 24 * 60 * 60 * 1_000_000;

/// All rows about one file. Each of the values has its type first.
pub(crate) fn rows_about(
    file: &PlannedFile,
    day: Day,
    values: &BTreeSet<(&str, &str)>,
) -> Result<RecordBatch> {
    let path = path_for_duckdb(file);
    let about_the_file = (ABOUT_THE_FILE, ABOUT_THE_FILE);
    let values = || std::iter::once(&about_the_file).chain(values);
    let count = values().count();
    let paths = (0..count).map(|row| (row == 0).then_some(path));
    let beginning = i64::from(day.0) * MICROSECONDS_PER_DAY;
    let rows = RecordBatch::try_from_iter([
        (
            "day",
            array(TimestampMicrosecondArray::from_value(beginning, count)),
        ),
        (
            "value",
            array(StringArray::from_iter_values(
                values().map(|(_, value)| value),
            )),
        ),
        (
            "type",
            array(StringArray::from_iter_values(
                values().map(|(type_, _)| type_),
            )),
        ),
        (
            "file_number",
            array(Int64Array::from_value(number_of(path), count)),
        ),
        ("data_file", array(paths.collect::<StringArray>())),
    ]);
    rows.map_err(|error| permanent(error.to_string()))
}

/// Which files of events a file of the index is about.
pub(crate) async fn subjects(files: &TableFiles, index: &PlannedFile) -> Result<Vec<String>> {
    let rows = rows_with(files, index, &[ABOUT_THE_FILE].into()).await?;
    Ok(rows.into_iter().filter_map(|row| row.path).collect())
}

/// For each file of events that the index has, whether an event in it has one of the values.
pub(crate) async fn look_up(
    files: &TableFiles,
    index: &[PlannedFile],
    wanted: &[Entity],
) -> Result<HashMap<String, bool>> {
    let texts = wanted.iter().map(|it| it.value.as_str());
    let texts: BTreeSet<&str> = texts.chain([ABOUT_THE_FILE]).collect();
    let mut known = HashMap::new();
    for some in index.chunks(READ_AT_ONCE) {
        let rows = some.iter().map(|index| rows_with(files, index, &texts));
        for rows in try_join_all(rows).await? {
            let having = rows.iter().filter(|row| row.is_one_of(wanted));
            let having: HashSet<i64> = having.map(|row| row.file_number).collect();
            known.extend(rows.into_iter().filter_map(|row| {
                let path = row.path?;
                Some((path, having.contains(&row.file_number)))
            }));
        }
    }
    Ok(known)
}

struct Row {
    type_: String,
    value: String,
    file_number: i64,
    path: Option<String>,
}

impl Row {
    fn is_one_of(&self, wanted: &[Entity]) -> bool {
        let mut wanted = wanted.iter();
        wanted.any(|it| it.type_.as_str() == self.type_ && it.value.as_str() == self.value)
    }
}

async fn rows_with(
    files: &TableFiles,
    index: &PlannedFile,
    texts: &BTreeSet<&str>,
) -> Result<Vec<Row>> {
    let columns = ["type", "file_number", "data_file"];
    let wanted = WantedRows {
        column: "value",
        texts,
    };
    let batches = files.rows_with(index, &columns, wanted).await?;
    Ok(batches.iter().flat_map(read_rows).collect())
}

fn read_rows(batch: &RecordBatch) -> Vec<Row> {
    let texts = |name: &str| batch[name].as_string::<i32>();
    let (types, values, paths) = (texts("type"), texts("value"), texts("data_file"));
    let numbers = batch["file_number"].as_primitive::<Int64Type>();
    let rows = (0..batch.num_rows()).map(|row| Row {
        type_: types.value(row).to_owned(),
        value: values.value(row).to_owned(),
        file_number: numbers.value(row),
        path: paths.is_valid(row).then(|| paths.value(row).to_owned()),
    });
    rows.collect()
}

/// If two files had the same number, a search would read both, and miss nothing.
fn number_of(path: &str) -> i64 {
    let digest = sha256(path.as_bytes());
    let number = u64::from_str_radix(&digest.as_str()[..16], 16);
    number.expect("a digest has hex digits").cast_signed()
}

fn array(array: impl Array + 'static) -> ArrayRef {
    Arc::new(array)
}

fn permanent(message: String) -> InterfaceError {
    InterfaceError::new(ErrorKind::Permanent, message)
}
