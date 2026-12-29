"""The Iceberg tables that Storage writes, and where they are."""

from dataclasses import dataclass
from pathlib import Path

import pyarrow as pa
from pyiceberg.catalog import Catalog
from pyiceberg.catalog.sql import SqlCatalog
from pyiceberg.exceptions import NoSuchTableError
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

# PyIceberg would repeat a commit on top of someone else's. That could add rows a second time, so
# the caller must look at the table again instead.
PROPERTIES = {"commit.retry.num-retries": "0", "write.parquet.compression-codec": "zstd"}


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

DEFINITIONS = {
    "events": TableDefinition(_EVENTS, _by_day(_EVENTS, "event_time")),
    # Its rows have no time of their own.
    "parse_failures": TableDefinition(_PARSE_FAILURES, UNPARTITIONED_PARTITION_SPEC),
    "stage_stats": TableDefinition(_STAGE_STATS, _by_day(_STAGE_STATS, "window_start")),
}


def open_local_catalog(folder: Path) -> Catalog:
    folder.mkdir(parents=True, exist_ok=True)
    catalog = SqlCatalog(
        "local", uri=f"sqlite:///{folder}/catalog.db", warehouse=f"file://{folder}/tables"
    )
    catalog.create_namespace_if_not_exists(NAMESPACE)
    return catalog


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


def arrow_schema(name: str) -> pa.Schema:
    return DEFINITIONS[name].schema.as_arrow()
