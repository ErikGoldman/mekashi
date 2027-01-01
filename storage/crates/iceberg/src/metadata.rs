//! The metadata file of a table. Each change writes a new one. It lists the snapshots of the table, because the format has
//! no other place for them, so somebody has to let the oldest go.

use std::collections::BTreeMap;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use siem_contracts::Result;
use uuid::Uuid;

use crate::errors::permanent;
use crate::schema::{PartitionSpec, Schema, SortOrder, TableDefinition};

/// The branch that every reader reads.
const MAIN: &str = "main";
/// What some libraries write for a table without snapshots.
const NO_SNAPSHOT: i64 = -1;

/// What other Iceberg libraries should keep to if they write to a table.
const PROPERTIES: [(&str, &str); 5] = [
    // A library would repeat a refused commit on top of what its caller has not seen.
    ("commit.retry.num-retries", "0"),
    ("write.parquet.compression-codec", "zstd"),
    ("write.parquet.row-group-limit", "20000"),
    ("write.metadata.delete-after-commit.enabled", "true"),
    ("write.metadata.previous-versions-max", "20"),
];

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Metadata {
    format_version: u8,
    pub table_uuid: String,
    pub location: String,
    pub last_sequence_number: i64,
    pub last_updated_ms: i64,
    schemas: Vec<Schema>,
    partition_specs: Vec<PartitionSpec>,
    sort_orders: Vec<SortOrder>,
    default_sort_order_id: i32,
    current_snapshot_id: Option<i64>,
    #[serde(default)]
    pub snapshots: Vec<Arc<Snapshot>>,
    #[serde(default)]
    snapshot_log: Vec<SnapshotLogEntry>,
    #[serde(default)]
    pub metadata_log: Vec<MetadataLogEntry>,
    #[serde(default)]
    refs: BTreeMap<String, Reference>,
    /// What this library neither needs nor changes.
    #[serde(flatten)]
    others: Map<String, Value>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct Snapshot {
    pub snapshot_id: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_snapshot_id: Option<i64>,
    pub sequence_number: i64,
    pub timestamp_ms: i64,
    pub manifest_list: String,
    #[serde(default)]
    pub summary: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_id: Option<i32>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct SnapshotLogEntry {
    snapshot_id: i64,
    timestamp_ms: i64,
}

/// A metadata file that the table had before.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct MetadataLogEntry {
    pub metadata_file: String,
    pub timestamp_ms: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
struct Reference {
    snapshot_id: i64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(flatten)]
    others: Map<String, Value>,
}

impl Metadata {
    pub fn new(definition: &TableDefinition, location: String, now: i64) -> Self {
        let schema = Schema::new(&definition.columns);
        let spec = definition.day_of.map(|column| {
            PartitionSpec::by_day(schema.field(column).expect("the table has its own column"))
        });
        let spec = spec.unwrap_or_else(PartitionSpec::unpartitioned);
        let sorted_by = definition.sorted_by.iter();
        let sorted_by = sorted_by.map(|column| {
            let column = schema.field(column);
            column.expect("the table has its own column")
        });
        let sort_order = SortOrder::by(&sorted_by.collect::<Vec<_>>());
        let properties: BTreeMap<_, _> = PROPERTIES.into();
        let others = serde_json::json!({
            "last-column-id": schema.last_column_id(),
            "current-schema-id": schema.schema_id,
            "default-spec-id": spec.spec_id,
            "last-partition-id": spec.last_field_id(),
            "properties": properties,
        });
        let Value::Object(others) = others else {
            unreachable!("it is an object")
        };
        Self {
            format_version: 2,
            table_uuid: Uuid::new_v4().to_string(),
            location,
            last_sequence_number: 0,
            last_updated_ms: now,
            schemas: vec![schema],
            partition_specs: vec![spec],
            default_sort_order_id: sort_order.order_id,
            sort_orders: vec![sort_order],
            current_snapshot_id: None,
            snapshots: Vec::new(),
            snapshot_log: Vec::new(),
            metadata_log: Vec::new(),
            refs: BTreeMap::new(),
            others,
        }
    }

    /// Refuses what this library would read wrongly.
    pub fn read(file: &[u8], name: &str) -> Result<Self> {
        let read: Self =
            serde_json::from_slice(file).map_err(|error| permanent(format!("{name}: {error}")))?;
        let days = read.partition_specs.iter().flat_map(|spec| &spec.fields);
        let is_known = read.format_version == 2
            && read.schemas.len() == 1
            && read.partition_specs.len() == 1
            && read.sort_orders.len() == 1
            && days.clone().count() <= 1
            && days.clone().all(|field| field.transform == "day");
        if !is_known {
            let message = "only tables of version 2 with one schema, one order and at most a partition by day are supported";
            return Err(permanent(format!("{name}: {message}")));
        }
        Ok(read)
    }

    pub fn write(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|error| permanent(error.to_string()))
    }

    pub fn schema(&self) -> &Schema {
        &self.schemas[0]
    }

    pub fn partition_spec(&self) -> &PartitionSpec {
        &self.partition_specs[0]
    }

    pub fn sort_order(&self) -> &SortOrder {
        &self.sort_orders[0]
    }

    pub fn head(&self) -> Option<i64> {
        self.current_snapshot_id.filter(|id| *id != NO_SNAPSHOT)
    }

    pub fn current_snapshot(&self) -> Result<Option<&Snapshot>> {
        let Some(head) = self.head() else {
            return Ok(None);
        };
        // The newest one is usually the last.
        let found = self.snapshots.iter().rfind(|it| it.snapshot_id == head);
        match found {
            Some(snapshot) => Ok(Some(snapshot)),
            None => Err(permanent(format!(
                "{}: snapshot {head} is gone",
                self.location
            ))),
        }
    }

    /// The same table without the snapshot `last` and all before it. Nothing happens if it is gone already.
    pub fn without_snapshots_until(&self, last: i64) -> Self {
        let mut next = self.clone();
        if let Some(position) = next.snapshots.iter().position(|it| it.snapshot_id == last) {
            next.snapshots.drain(..=position);
        }
        let is_listed = |id| next.snapshots.iter().any(|it| it.snapshot_id == id);
        next.snapshot_log.retain(|it| is_listed(it.snapshot_id));
        next
    }

    /// The same table with one more snapshot. `left` is the metadata file that the table has now. Returns also the
    /// `forgotten` oldest metadata files, which the table does not name any more.
    pub fn with_snapshot(
        &self,
        snapshot: Snapshot,
        left: String,
        forgotten: u32,
    ) -> (Self, Vec<MetadataLogEntry>) {
        let mut next = self.clone();
        let (snapshot_id, timestamp_ms) = (snapshot.snapshot_id, snapshot.timestamp_ms);
        next.metadata_log.push(MetadataLogEntry {
            metadata_file: left,
            timestamp_ms: self.last_updated_ms,
        });
        let outdated = next.metadata_log.drain(..forgotten as usize).collect();
        next.last_sequence_number = snapshot.sequence_number;
        next.last_updated_ms = timestamp_ms;
        next.current_snapshot_id = Some(snapshot_id);
        next.snapshot_log.push(SnapshotLogEntry {
            snapshot_id,
            timestamp_ms,
        });
        next.snapshots.push(Arc::new(snapshot));
        let main = next.refs.entry(MAIN.to_owned()).or_insert(Reference {
            snapshot_id,
            kind: "branch".to_owned(),
            others: Map::new(),
        });
        main.snapshot_id = snapshot_id;
        (next, outdated)
    }
}
