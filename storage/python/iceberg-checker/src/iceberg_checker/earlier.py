"""How PyIceberg writes the tables of Storage, to compare it with the library that Storage has."""

import json
from typing import Any

import pyarrow as pa
from pyiceberg.catalog import Catalog
from pyiceberg.expressions import In
from pyiceberg.partitioning import UNPARTITIONED_PARTITION_SPEC, PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.table import Table
from pyiceberg.transforms import DayTransform
from pyiceberg.types import (
    ListType,
    LongType,
    NestedField,
    PrimitiveType,
    StringType,
    StructType,
    TimestamptzType,
)

NAMESPACE = "siem"
PROPERTIES = {
    "commit.retry.num-retries": "0",
    "write.parquet.compression-codec": "zstd",
    "write.parquet.row-group-limit": "20000",
    "write.metadata.delete-after-commit.enabled": "true",
    "write.metadata.previous-versions-max": "20",
}


def _columns(first_id: int, **types: PrimitiveType) -> list[NestedField]:
    return [
        NestedField(first_id + offset, name, type_, required=True)
        for offset, (name, type_) in enumerate(types.items())
    ]


def _by_day(schema: Schema, column: str) -> PartitionSpec:
    source = schema.find_field(column).field_id
    return PartitionSpec(PartitionField(source, 1000, DayTransform(), f"{column}_day"))


def _typed_values(first_id: int, name: str) -> NestedField:
    value = StructType(*_columns(first_id + 2, type=StringType(), value=StringType()))
    return NestedField(first_id, name, ListType(first_id + 1, value, True), required=True)


_EVENTS = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        event_id=StringType(),
        record_id=StringType(),
        position=LongType(),
        raw_object_id=StringType(),
        source_id=StringType(),
        parser_id=StringType(),
        promotion_seq=LongType(),
        event_time=TimestamptzType(),
        received_at=TimestamptzType(),
        ocsf=StringType(),
        unmapped=StringType(),
    ),
    _typed_values(50, "entities"),
    _typed_values(70, "indexed_values"),
)
_PARSE_FAILURES = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        raw_object_id=StringType(),
        record_index=LongType(),
        record_id=StringType(),
        source_id=StringType(),
        parser_id=StringType(),
        fingerprint=StringType(),
        error=StringType(),
        machine=StringType(),
        state=StringType(),
    )
)
_CASE_HISTORY = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        case_id=StringType(),
        changed_at=TimestamptzType(),
        change=StringType(),
        actor=StringType(),
    ),
    NestedField(20, "signal_ids", ListType(21, StringType(), True), required=True),
    NestedField(30, "merged_into_case_id", StringType(), required=False),
    NestedField(31, "verdict_label", StringType(), required=False),
    NestedField(32, "note", StringType(), required=False),
)
_DEFINITIONS = {
    "events": (_EVENTS, _by_day(_EVENTS, "event_time")),
    "parse_failures": (_PARSE_FAILURES, UNPARTITIONED_PARTITION_SPEC),
    "case_history": (_CASE_HISTORY, _by_day(_CASE_HISTORY, "changed_at")),
}


def commit(
    catalog: Catalog,
    table: str,
    rows: list[dict[str, Any]],
    items: list[Any],
    replaced: list[str],
) -> str:
    """Returns the new snapshot."""
    schema, partition = _DEFINITIONS[table]
    found = catalog.create_table_if_not_exists(
        (NAMESPACE, table), schema, partition_spec=partition, properties=PROPERTIES
    )
    arrow = found.schema().as_arrow()
    added = pa.Table.from_pylist([_with_times(row, arrow) for row in rows], schema=arrow)
    with found.transaction() as transaction:
        if replaced:
            transaction.delete(In(term="raw_object_id", literals=tuple(replaced)))
        transaction.append(added, {"siem.items": json.dumps(items)})
    return _head(found)


def _with_times(record: dict[str, Any], schema: pa.Schema) -> dict[str, Any]:
    times = [field for field in schema if pa.types.is_timestamp(field.type)]
    return record | {
        field.name: pa.scalar(record[field.name]).cast(field.type).as_py() for field in times
    }


def _head(table: Table) -> str:
    snapshot = table.current_snapshot()
    assert snapshot is not None
    return str(snapshot.snapshot_id)
