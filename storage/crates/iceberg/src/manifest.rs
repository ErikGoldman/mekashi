//! The two kinds of lists below a metadata file: a snapshot has a list of manifests, and each manifest has a list of
//! data files. Neither ever changes once it is written.

use std::collections::BTreeMap;
use std::sync::LazyLock;

use serde::{Deserialize, Deserializer, Serialize};
use serde_bytes::ByteBuf;
use serde_json::{Value, json};
use siem_contracts::Result;

use crate::avro;
use crate::day::{Day, Days};
use crate::errors::permanent;
use crate::schema::{PartitionSpec, Schema};

/// One line in the list of a snapshot.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ManifestFile {
    pub manifest_path: String,
    pub manifest_length: i64,
    pub partition_spec_id: i32,
    /// 0 for data. Another library may write 1 for separate deletions.
    pub content: i32,
    pub sequence_number: i64,
    pub min_sequence_number: i64,
    pub added_snapshot_id: i64,
    pub added_files_count: i32,
    pub existing_files_count: i32,
    pub deleted_files_count: i32,
    pub added_rows_count: i64,
    pub existing_rows_count: i64,
    pub deleted_rows_count: i64,
    pub partitions: Option<Vec<PartitionSummary>>,
    pub key_metadata: Option<ByteBuf>,
}

/// The least and the greatest value of one partition field.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PartitionSummary {
    pub contains_null: bool,
    pub contains_nan: Option<bool>,
    pub lower_bound: Option<ByteBuf>,
    pub upper_bound: Option<ByteBuf>,
}

impl ManifestFile {
    pub fn live_files(&self) -> u32 {
        self.added_files_count.unsigned_abs() + self.existing_files_count.unsigned_abs()
    }

    pub fn has_only_data(&self) -> bool {
        self.content == 0
    }

    pub fn live_rows(&self) -> i64 {
        self.added_rows_count + self.existing_rows_count
    }

    /// Whether it has to be opened by a reader who wants these days.
    pub fn may_have(&self, days: &Days) -> bool {
        self.live_files() > 0
            && self
                .days()
                .is_none_or(|(first, last)| days.may_be_within(first, last))
    }

    /// None if it does not say, or if some of its files have no day.
    fn days(&self) -> Option<(Day, Day)> {
        let [day] = self.partitions.as_deref()? else {
            return None;
        };
        if day.contains_null {
            return None;
        }
        let day_in = |bound: &Option<ByteBuf>| {
            let bytes = bound.as_ref()?.as_slice().try_into().ok()?;
            Some(Day(i32::from_le_bytes(bytes)))
        };
        Some((day_in(&day.lower_bound)?, day_in(&day.upper_bound)?))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "i32", into = "i32")]
pub enum Status {
    Existing,
    Added,
    /// Is not in the table any more. The entry only tells what a snapshot changed.
    Deleted,
}

impl TryFrom<i32> for Status {
    type Error = String;

    fn try_from(number: i32) -> std::result::Result<Self, String> {
        match number {
            0 => Ok(Self::Existing),
            1 => Ok(Self::Added),
            2 => Ok(Self::Deleted),
            _ => Err(format!("a data file cannot have the status {number}")),
        }
    }
}

impl From<Status> for i32 {
    fn from(status: Status) -> Self {
        match status {
            Status::Existing => 0,
            Status::Added => 1,
            Status::Deleted => 2,
        }
    }
}

/// One line in a manifest.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Entry {
    pub status: Status,
    /// None in a new entry takes the number from the manifest.
    pub snapshot_id: Option<i64>,
    /// The same.
    pub sequence_number: Option<i64>,
    pub file_sequence_number: Option<i64>,
    pub data_file: DataFile,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DataFile {
    pub content: i32,
    pub file_path: String,
    pub file_format: String,
    #[serde(deserialize_with = "read_partition")]
    pub partition: BTreeMap<String, Option<Day>>,
    pub record_count: i64,
    pub file_size_in_bytes: i64,
    pub column_sizes: Option<Vec<Pair<i64>>>,
    pub value_counts: Option<Vec<Pair<i64>>>,
    pub null_value_counts: Option<Vec<Pair<i64>>>,
    pub nan_value_counts: Option<Vec<Pair<i64>>>,
    pub lower_bounds: Option<Vec<Pair<ByteBuf>>>,
    pub upper_bounds: Option<Vec<Pair<ByteBuf>>>,
    pub key_metadata: Option<ByteBuf>,
    pub split_offsets: Option<Vec<i64>>,
    pub equality_ids: Option<Vec<i64>>,
    pub sort_order_id: Option<i32>,
}

/// A library writes a day that can be missing as a union, and others as a plain day.
fn read_partition<'de, D: Deserializer<'de>>(
    from: D,
) -> std::result::Result<BTreeMap<String, Option<Day>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum PlainOrUnion {
        Day(Day),
        Missing(()),
    }
    let days = BTreeMap::<String, PlainOrUnion>::deserialize(from)?;
    let days = days.into_iter().map(|(name, day)| match day {
        PlainOrUnion::Day(day) => (name, Some(day)),
        PlainOrUnion::Missing(()) => (name, None),
    });
    Ok(days.collect())
}

/// What is known about the column with the number `key`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Pair<T> {
    pub key: i32,
    pub value: T,
}

impl DataFile {
    /// None in a table without partitions, and for rows without a time.
    pub fn day(&self) -> Option<Day> {
        self.partition.values().next().copied().flatten()
    }

    /// The least and the greatest text in a column, which can both be shortened.
    pub fn bounds(&self, column: i32) -> Option<(&[u8], &[u8])> {
        Some((
            bound_of(self.lower_bounds.as_deref()?, column)?,
            bound_of(self.upper_bounds.as_deref()?, column)?,
        ))
    }
}

fn bound_of(bounds: &[Pair<ByteBuf>], column: i32) -> Option<&[u8]> {
    let found = bounds.iter().find(|bound| bound.key == column)?;
    Some(&found.value)
}

/// The live files of a manifest. An entry that takes numbers from the manifest gets them here.
pub fn read_manifest(file: &[u8], listed: &ManifestFile) -> Result<Vec<Entry>> {
    let entries: Vec<Entry> = avro::read(file, &listed.manifest_path)?;
    let live = entries
        .into_iter()
        .filter(|entry| entry.status != Status::Deleted);
    Ok(live
        .map(|entry| Entry {
            snapshot_id: entry.snapshot_id.or(Some(listed.added_snapshot_id)),
            sequence_number: entry.sequence_number.or(Some(listed.sequence_number)),
            file_sequence_number: entry.file_sequence_number.or(Some(listed.sequence_number)),
            ..entry
        })
        .collect())
}

pub fn read_list(file: &[u8], name: &str) -> Result<Vec<ManifestFile>> {
    avro::read(file, name)
}

/// The snapshot that writes a manifest or a list.
#[derive(Clone, Copy, Debug)]
pub struct Writing {
    pub snapshot_id: i64,
    pub sequence_number: i64,
}

/// Returns the file, and its line in the list.
pub fn write_manifest(
    path: String,
    writing: Writing,
    schema: &Schema,
    spec: &PartitionSpec,
    entries: &[Entry],
) -> Result<(ManifestFile, Vec<u8>)> {
    let notes = [
        ("schema", to_json(schema)?),
        ("partition-spec", to_json(&spec.fields)?),
        ("partition-spec-id", spec.spec_id.to_string()),
        ("format-version", "2".to_owned()),
        ("content", "data".to_owned()),
    ];
    let file = avro::write(&manifest_schema(spec), &notes, entries)?;
    let total = |status, count: fn(&Entry) -> i64| -> i64 {
        let chosen = entries.iter().filter(|entry| entry.status == status);
        chosen.map(count).sum()
    };
    let files = |status| i32::try_from(total(status, |_| 1)).expect("a manifest is smaller");
    let rows = |status| total(status, |entry| entry.data_file.record_count);
    let oldest = entries
        .iter()
        .filter(|entry| entry.status != Status::Deleted)
        .filter_map(|entry| entry.sequence_number)
        .chain([writing.sequence_number])
        .min();
    let listed = ManifestFile {
        manifest_path: path,
        manifest_length: i64::try_from(file.len()).expect("it fits into the memory"),
        partition_spec_id: spec.spec_id,
        content: 0,
        sequence_number: writing.sequence_number,
        min_sequence_number: oldest.unwrap_or(writing.sequence_number),
        added_snapshot_id: writing.snapshot_id,
        added_files_count: files(Status::Added),
        existing_files_count: files(Status::Existing),
        deleted_files_count: files(Status::Deleted),
        added_rows_count: rows(Status::Added),
        existing_rows_count: rows(Status::Existing),
        deleted_rows_count: rows(Status::Deleted),
        partitions: Some(spec.fields.iter().map(|_| summary(entries)).collect()),
        key_metadata: None,
    };
    Ok((listed, file))
}

fn to_json(it: &impl Serialize) -> Result<String> {
    serde_json::to_string(it).map_err(|error| permanent(error.to_string()))
}

fn summary(entries: &[Entry]) -> PartitionSummary {
    let days = || entries.iter().map(|entry| entry.data_file.day());
    let bound = |day: Option<Day>| day.map(|Day(day)| ByteBuf::from(day.to_le_bytes()));
    PartitionSummary {
        contains_null: days().any(|day| day.is_none()),
        contains_nan: Some(false),
        lower_bound: bound(days().flatten().min()),
        upper_bound: bound(days().flatten().max()),
    }
}

pub fn write_list(
    writing: Writing,
    parent: Option<i64>,
    manifests: &[ManifestFile],
) -> Result<Vec<u8>> {
    let parent = parent.map_or("null".to_owned(), |parent| parent.to_string());
    let notes = [
        ("snapshot-id", writing.snapshot_id.to_string()),
        ("parent-snapshot-id", parent),
        ("sequence-number", writing.sequence_number.to_string()),
        ("format-version", "2".to_owned()),
    ];
    avro::write(&LIST_SCHEMA, &notes, manifests)
}

fn optional(id: i32, name: &str, kind: Value) -> Value {
    json!({ "name": name, "field-id": id, "type": ["null", kind], "default": null })
}

fn required(id: i32, name: &str, kind: Value) -> Value {
    json!({ "name": name, "field-id": id, "type": kind })
}

/// Avro maps have only texts as keys, so Iceberg writes a list of pairs.
fn map(id: i32, name: &str, key_id: i32, value_id: i32, value: &str) -> Value {
    let pair = json!({
        "type": "record",
        "name": format!("k{key_id}_v{value_id}"),
        "fields": [required(key_id, "key", json!("int")), required(value_id, "value", json!(value))],
    });
    optional(
        id,
        name,
        json!({ "type": "array", "logicalType": "map", "items": pair }),
    )
}

fn list(id: i32, name: &str, element_id: i32, element: Value) -> Value {
    optional(
        id,
        name,
        json!({ "type": "array", "element-id": element_id, "items": element }),
    )
}

fn manifest_schema(spec: &PartitionSpec) -> apache_avro::Schema {
    let date = || json!({ "type": "int", "logicalType": "date" });
    let partition = spec
        .fields
        .iter()
        .map(|field| optional(field.field_id, &field.name, date()));
    let partition = json!({
        "type": "record", "name": "r102", "fields": partition.collect::<Vec<_>>(),
    });
    let data_file = json!({ "type": "record", "name": "r2", "fields": [
        required(134, "content", json!("int")),
        required(100, "file_path", json!("string")),
        required(101, "file_format", json!("string")),
        required(102, "partition", partition),
        required(103, "record_count", json!("long")),
        required(104, "file_size_in_bytes", json!("long")),
        map(108, "column_sizes", 117, 118, "long"),
        map(109, "value_counts", 119, 120, "long"),
        map(110, "null_value_counts", 121, 122, "long"),
        map(137, "nan_value_counts", 138, 139, "long"),
        map(125, "lower_bounds", 126, 127, "bytes"),
        map(128, "upper_bounds", 129, 130, "bytes"),
        optional(131, "key_metadata", json!("bytes")),
        list(132, "split_offsets", 133, json!("long")),
        list(135, "equality_ids", 136, json!("long")),
        optional(140, "sort_order_id", json!("int")),
    ]});
    parse(
        &json!({ "type": "record", "name": "manifest_entry", "fields": [
            required(0, "status", json!("int")),
            optional(1, "snapshot_id", json!("long")),
            optional(3, "sequence_number", json!("long")),
            optional(4, "file_sequence_number", json!("long")),
            required(2, "data_file", data_file),
        ]}),
    )
}

static LIST_SCHEMA: LazyLock<apache_avro::Schema> = LazyLock::new(|| {
    let summary = json!({ "type": "record", "name": "r508", "fields": [
        required(509, "contains_null", json!("boolean")),
        optional(518, "contains_nan", json!("boolean")),
        optional(510, "lower_bound", json!("bytes")),
        optional(511, "upper_bound", json!("bytes")),
    ]});
    parse(
        &json!({ "type": "record", "name": "manifest_file", "fields": [
            required(500, "manifest_path", json!("string")),
            required(501, "manifest_length", json!("long")),
            required(502, "partition_spec_id", json!("int")),
            required(517, "content", json!("int")),
            required(515, "sequence_number", json!("long")),
            required(516, "min_sequence_number", json!("long")),
            required(503, "added_snapshot_id", json!("long")),
            required(504, "added_files_count", json!("int")),
            required(505, "existing_files_count", json!("int")),
            required(506, "deleted_files_count", json!("int")),
            required(512, "added_rows_count", json!("long")),
            required(513, "existing_rows_count", json!("long")),
            required(514, "deleted_rows_count", json!("long")),
            list(507, "partitions", 508, summary),
            optional(519, "key_metadata", json!("bytes")),
        ]}),
    )
});

fn parse(schema: &Value) -> apache_avro::Schema {
    apache_avro::Schema::parse(schema.clone()).expect("this schema is valid")
}
