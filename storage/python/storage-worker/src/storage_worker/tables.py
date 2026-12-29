"""The Iceberg tables that Storage writes, and where they are."""

import fcntl
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pyarrow as pa
from pyiceberg.catalog import Catalog
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.exceptions import NoSuchTableError
from pyiceberg.manifest import DataFile
from pyiceberg.partitioning import UNPARTITIONED_PARTITION_SPEC, PartitionField, PartitionSpec
from pyiceberg.schema import Schema
from pyiceberg.table import Table
from pyiceberg.transforms import DayTransform
from pyiceberg.types import (
    BooleanType,
    ListType,
    LongType,
    NestedField,
    PrimitiveType,
    StringType,
    StructType,
    TimestamptzType,
)

NAMESPACE = "siem"

# PyIceberg would repeat a commit on top of someone else's. That could add rows a second time, so
# the caller must look at the table again instead.
NO_RETRIES = {"commit.retry.num-retries": "0"}
PROPERTIES = {**NO_RETRIES, "write.parquet.compression-codec": "zstd"}


class RetriesAreOn(Exception):
    """PyIceberg would put a refused commit on top of what the caller has not seen."""


@dataclass(frozen=True)
class TableDefinition:
    schema: Schema
    partition: PartitionSpec


def _columns(first_id: int, **types: PrimitiveType) -> list[NestedField]:
    return [
        NestedField(first_id + offset, name, type_, required=True)
        for offset, (name, type_) in enumerate(types.items())
    ]


def _by_day(schema: Schema, column: str) -> PartitionSpec:
    field = PartitionField(
        source_id=schema.find_field(column).field_id,
        field_id=1000,
        transform=DayTransform(),
        name=f"{column}_day",
    )
    return PartitionSpec(field)


_ENTITIES = NestedField(
    50,
    "entities",
    ListType(51, StructType(*_columns(52, type=StringType(), value=StringType())), True),
    required=True,
)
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
        ocsf=StringType(),
        unmapped=StringType(),
    ),
    _ENTITIES,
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
        state=StringType(),
    )
)
_STAGE_STATS = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        stat_id=StringType(),
        stage=StringType(),
        source_id=StringType(),
        window_start=TimestamptzType(),
        window_end=TimestamptzType(),
        records_in=LongType(),
        records_out=LongType(),
        failures=LongType(),
        skipped=LongType(),
        bytes=LongType(),
    )
)
_SIGNALS = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        signal_id=StringType(),
        rule_id=StringType(),
        rule_version=LongType(),
        window_start=TimestamptzType(),
        window_end=TimestamptzType(),
        source_id=StringType(),
        severity=StringType(),
        mandatory_alert=BooleanType(),
        event_time=TimestamptzType(),
        is_replay=BooleanType(),
    ),
    _ENTITIES,
    NestedField(60, "event_ids", ListType(61, StringType(), True), required=True),
)
_SIGNAL_ENTITIES = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        entity_type=StringType(),
        entity_value=StringType(),
        event_time=TimestamptzType(),
        signal_id=StringType(),
        source_id=StringType(),
        rule_id=StringType(),
        severity=StringType(),
    )
)
_GROUP_REVIEWS = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        entity_type=StringType(),
        entity_value=StringType(),
        window_start=TimestamptzType(),
        reviewed_at=TimestamptzType(),
        math_score=LongType(),
        model_result=StringType(),
        reason=StringType(),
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
_COST_LOG = Schema(
    *_columns(
        1,
        schema_version=LongType(),
        trace_id=StringType(),
        cost_id=StringType(),
        request_id=StringType(),
        stage=StringType(),
        spent_at=TimestamptzType(),
        cost_microusd=LongType(),
    ),
    NestedField(20, "source_id", StringType(), required=False),
    NestedField(30, "model_name", StringType(), required=False),
)

# One row for each file of events, so an index that lists a file has all of its entities.
_VALUE_INDEX = Schema(NestedField(1, "data_file", StringType(), required=True), _ENTITIES)

VALUE_INDEX = "value_index"

DEFINITIONS = {
    "events": TableDefinition(_EVENTS, _by_day(_EVENTS, "event_time")),
    # Its rows have no time of their own.
    "parse_failures": TableDefinition(_PARSE_FAILURES, UNPARTITIONED_PARTITION_SPEC),
    "stage_stats": TableDefinition(_STAGE_STATS, _by_day(_STAGE_STATS, "window_start")),
    "signals": TableDefinition(_SIGNALS, _by_day(_SIGNALS, "event_time")),
    "signal_entities": TableDefinition(_SIGNAL_ENTITIES, _by_day(_SIGNAL_ENTITIES, "event_time")),
    "group_reviews": TableDefinition(_GROUP_REVIEWS, _by_day(_GROUP_REVIEWS, "reviewed_at")),
    "case_history": TableDefinition(_CASE_HISTORY, _by_day(_CASE_HISTORY, "changed_at")),
    "cost_log": TableDefinition(_COST_LOG, _by_day(_COST_LOG, "spent_at")),
    VALUE_INDEX: TableDefinition(_VALUE_INDEX, UNPARTITIONED_PARTITION_SPEC),
}


def open_local_catalog(folder: Path) -> Catalog:
    folder.mkdir(parents=True, exist_ok=True)
    with _alone_in(folder):
        catalog = SqlCatalog(
            "local", uri=f"sqlite:///{folder}/catalog.db", warehouse=f"file://{folder}/tables"
        )
        catalog.create_namespace_if_not_exists(NAMESPACE)
    return catalog


@contextmanager
def _alone_in(folder: Path) -> Iterator[None]:
    """Two workers that open a new catalog at once would both create it, and one would stop."""
    with (folder / "opening.lock").open("w") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        yield


def load_or_create(catalog: Catalog, name: str) -> Table:
    found = find(catalog, name)
    if found is not None:
        return found
    definition = DEFINITIONS[name]
    return catalog.create_table_if_not_exists(
        (NAMESPACE, name),
        definition.schema,
        partition_spec=definition.partition,
        properties=PROPERTIES,
    )


def find(catalog: Catalog, name: str) -> Table | None:
    """None if nothing was ever written to the table."""
    if name not in DEFINITIONS:
        raise KeyError(f"there is no table {name}")
    try:
        return catalog.load_table((NAMESPACE, name))
    except NoSuchTableError:
        return None


def refuse_retries(table: Table) -> None:
    """Everybody who changes a table calls this first."""
    if not NO_RETRIES.items() <= table.properties.items():
        raise RetriesAreOn(f"alarm: {table.name()} lacks the setting {NO_RETRIES}")


def files_of(table: Table) -> list[DataFile]:
    """Commits replace whole files, so none has separate deletions."""
    files = []
    for task in table.scan().plan_files():
        assert not task.delete_files, "a file with separate deletions needs another reader"
        files.append(task.file)
    return files


def path_of(file: DataFile) -> str:
    return file.file_path.removeprefix("file://")


def data_files(catalog: Catalog, name: str) -> list[tuple[str, int]]:
    """The path and size of each."""
    table = find(catalog, name)
    files = [] if table is None else files_of(table)
    return [(path_of(file), file.file_size_in_bytes) for file in files]


def sizes(catalog: Catalog) -> list[dict[str, Any]]:
    """Of what the tables have now. Files of older snapshots are still there, and do not count."""
    return [
        {"table": name, "files": len(files), "bytes": sum(size for _, size in files)}
        for name in DEFINITIONS
        if (files := data_files(catalog, name))
    ]


def arrow_schema(name: str) -> pa.Schema:
    return DEFINITIONS[name].schema.as_arrow()
